"""
FastAPI application factory for VaultShare.
Sets security headers middleware, registers exception handlers, mounts routers and static files.
"""
import os
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.base import BaseHTTPMiddleware
from database.session import Base, engine, init_db
from web.routes import auth_router, file_router, admin_router, view_router

templates = Jinja2Templates(directory="web/templates")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """
    Middleware injecting OWASP-recommended HTTP security headers into every response.
    Protects against clickjacking, MIME-sniffing, XSS, and unauthorized framing.
    """

    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self' https:; "
            "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://unpkg.com https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data: https:;"
        )
        return response


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    vault_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "storage", "encrypted_vault")
    os.makedirs(vault_dir, exist_ok=True)
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="VaultShare",
        description="Secure-by-design encrypted file sharing with OOP role hierarchy, admin approval workflow, and AES-256 Fernet encryption at rest.",
        version="2.0.0",
        lifespan=lifespan,
    )

    app.add_middleware(SecurityHeadersMiddleware)

    # Mount static assets
    static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
    os.makedirs(static_dir, exist_ok=True)
    app.mount("/static", StaticFiles(directory=static_dir), name="static")

    # Register Routers
    app.include_router(view_router)
    app.include_router(auth_router)
    app.include_router(file_router)
    app.include_router(admin_router)

    # Global Exception Handlers
    @app.exception_handler(PermissionError)
    def permission_error_handler(request: Request, exc: PermissionError):
        accept = request.headers.get("accept", "")
        if "text/html" in accept:
            return templates.TemplateResponse(
                request=request,
                name="access_denied.html",
                context={
                    "current_user": getattr(request.state, "user", None),
                    "attempted_action": "RESTRICTED_OPERATION",
                    "required_interface": "Role Authorization Boundary",
                    "target_resource": str(exc),
                    "active_nav": "dashboard",
                },
                status_code=status.HTTP_403_FORBIDDEN,
            )
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={"error": "Access Denied", "detail": str(exc)},
        )

    return app


app = create_app()
