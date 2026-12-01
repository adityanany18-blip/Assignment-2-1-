"""
General navigational views: landing redirection, Permissions Matrix, and Access Denied demos.
"""
from typing import Optional
from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from web.dependencies import get_current_user_optional, get_or_create_csrf_token
from core.factory import PermissionFactory
from core.roles import User

router = APIRouter(tags=["views"])
templates = Jinja2Templates(directory="web/templates")


@router.get("/", response_class=HTMLResponse)
def index_redirect(
    current_user: Optional[User] = Depends(get_current_user_optional),
):
    if current_user:
        return RedirectResponse(url="/dashboard", status_code=status.HTTP_302_FOUND)
    return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)


@router.get("/permissions-matrix", response_class=HTMLResponse)
def permissions_matrix_page(
    request: Request,
    current_user: Optional[User] = Depends(get_current_user_optional),
):
    matrix = PermissionFactory.get_permission_matrix()
    csrf_token = get_or_create_csrf_token(request)

    return templates.TemplateResponse(
        request=request,
        name="permissions_matrix.html",
        context={
            "current_user": current_user,
            "matrix": matrix,
            "csrf_token": csrf_token,
            "active_nav": "matrix",
        },
    )


@router.get("/access-denied", response_class=HTMLResponse)
def access_denied_page(
    request: Request,
    action: Optional[str] = "unauthorized_action",
    resource: Optional[str] = "Restricted Vault Asset",
    interface: Optional[str] = "IWritable / IAdministrable",
    current_user: Optional[User] = Depends(get_current_user_optional),
):
    return templates.TemplateResponse(
        request=request,
        name="access_denied.html",
        context={
            "current_user": current_user,
            "attempted_action": action,
            "target_resource": resource,
            "required_interface": interface,
            "active_nav": "dashboard",
        },
        status_code=status.HTTP_403_FORBIDDEN,
    )


@router.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "VaultShare",
        "encryption": "AES-256 (Fernet)",
        "architecture": "OOP Role Hierarchy",
    }
