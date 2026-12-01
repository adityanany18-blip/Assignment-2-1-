"""
Routes package for VaultShare.
"""
from web.routes.auth_routes import router as auth_router
from web.routes.file_routes import router as file_router
from web.routes.admin_routes import router as admin_router
from web.routes.view_routes import router as view_router

__all__ = [
    "auth_router",
    "file_router",
    "admin_router",
    "view_router",
]
