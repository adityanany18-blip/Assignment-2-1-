"""
Administrative routes for user management, role assignments, approval workflows,
permission overrides, and audit log inspection & CSV export.
Enforces IAdministrable capabilities polymorphically.
"""
import urllib.parse
from typing import List, Optional
from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from web.dependencies import (
    get_audit_service,
    get_auth_service,
    get_client_ip,
    get_current_user,
    get_db,
    get_or_create_csrf_token,
    verify_csrf,
)
from services.audit_service import AuditService
from services.auth_service import AuthService
from core.roles import User
from database.models import UserModel

router = APIRouter(prefix="/admin", tags=["admin"])
templates = Jinja2Templates(directory="web/templates")


@router.get("", response_class=HTMLResponse)
def admin_panel(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    audit_service: AuditService = Depends(get_audit_service),
    auth_service: Optional[AuthService] = Depends(get_auth_service),
    user_filter: Optional[str] = None,
    action_filter: Optional[str] = None,
    status_filter: Optional[str] = None,
    success: Optional[str] = None,
    error: Optional[str] = None,
):
    ip = get_client_ip(request)

    # Polymorphic authorization check
    if not current_user.has_permission("manage_users") and not current_user.has_permission("view_audit_log"):
        audit_service.log(
            action="ADMIN_PANEL_DENIED",
            username=current_user.username,
            status="DENIED",
            user_id=current_user.id,
            resource_type="admin",
            ip_address=ip,
            details=f"Role '{current_user.role_name}' attempted unauthorized access to Admin Operations Console.",
        )
        return templates.TemplateResponse(
            request=request,
            name="access_denied.html",
            context={
                "current_user": current_user,
                "attempted_action": "admin_console_access",
                "required_interface": "IAdministrable.can_manage_users()",
                "target_resource": "System Administration Center",
                "active_nav": "admin",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )

    users = db.query(UserModel).order_by(UserModel.id.asc()).all()
    logs = audit_service.get_logs(
        limit=150,
        user_filter=user_filter,
        action_filter=action_filter,
        status_filter=status_filter,
    )
    stats = audit_service.get_stats()
    pending_count = auth_service.get_pending_count() if isinstance(auth_service, AuthService) else 0
    csrf_token = get_or_create_csrf_token(request)

    response = templates.TemplateResponse(
        request=request,
        name="admin.html",
        context={
            "current_user": current_user,
            "users": users,
            "audit_logs": logs,
            "stats": stats,
            "pending_count": pending_count,
            "csrf_token": csrf_token,
            "active_nav": "admin",
            "success_msg": success,
            "error_msg": error,
        },
    )
    response.set_cookie("csrf_token", csrf_token, httponly=False, samesite="lax")
    return response


# --- Admin Approval Requests Queue ---

@router.get("/approvals", response_class=HTMLResponse)
def approval_requests_page(
    request: Request,
    current_user: User = Depends(get_current_user),
    auth_service: AuthService = Depends(get_auth_service),
    audit_service: AuditService = Depends(get_audit_service),
    success: Optional[str] = None,
    error: Optional[str] = None,
):
    ip = get_client_ip(request)

    # Polymorphic authorization check
    if not current_user.has_permission("approve_users") and not current_user.has_permission("manage_users"):
        audit_service.log(
            action="APPROVALS_PAGE_DENIED",
            username=current_user.username,
            status="DENIED",
            user_id=current_user.id,
            resource_type="admin",
            ip_address=ip,
            details=f"Unauthorized access to Approval Requests page.",
        )
        return templates.TemplateResponse(
            request=request,
            name="access_denied.html",
            context={
                "current_user": current_user,
                "attempted_action": "approve_users",
                "required_interface": "IAdministrable.can_approve_users()",
                "target_resource": "Approval Requests Queue",
                "active_nav": "approvals",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )

    pending_users = auth_service.get_pending_users()
    pending_count = len(pending_users)
    csrf_token = get_or_create_csrf_token(request)

    response = templates.TemplateResponse(
        request=request,
        name="approval_requests.html",
        context={
            "current_user": current_user,
            "pending_users": pending_users,
            "pending_count": pending_count,
            "csrf_token": csrf_token,
            "active_nav": "approvals",
            "success_msg": success,
            "error_msg": error,
        },
    )
    response.set_cookie("csrf_token", csrf_token, httponly=False, samesite="lax")
    return response


@router.post("/approvals/{user_id}/approve")
def approve_user_action(
    user_id: int,
    request: Request,
    role_name: str = Form("viewer"),
    csrf_token: str = Form(...),
    current_user: User = Depends(get_current_user),
    auth_service: AuthService = Depends(get_auth_service),
    audit_service: AuditService = Depends(get_audit_service),
):
    ip = get_client_ip(request)
    if not verify_csrf(request, csrf_token):
        return RedirectResponse(url="/admin/approvals?error=CSRF+failed", status_code=status.HTTP_303_SEE_OTHER)

    if not current_user.has_permission("approve_users") and not current_user.has_permission("manage_users"):
        return templates.TemplateResponse(
            request=request,
            name="access_denied.html",
            context={
                "current_user": current_user,
                "attempted_action": "approve_user",
                "required_interface": "IAdministrable.can_approve_users()",
                "target_resource": f"User ID {user_id}",
                "active_nav": "approvals",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )

    try:
        user = auth_service.approve_user(
            user_id=user_id,
            assigned_role=role_name,
            admin_username=current_user.username,
            ip_address=ip,
        )
        return RedirectResponse(
            url=f"/admin/approvals?success=User+{user.username}+approved+with+role+{role_name}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        return RedirectResponse(
            url=f"/admin/approvals?error={str(exc)}",
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/approvals/{user_id}/approve-custom")
def approve_custom_action(
    user_id: int,
    request: Request,
    role_name: str = Form("viewer"),
    granted_permissions: Optional[List[str]] = Form(None),
    revoked_permissions: Optional[List[str]] = Form(None),
    csrf_token: str = Form(...),
    current_user: User = Depends(get_current_user),
    auth_service: AuthService = Depends(get_auth_service),
):
    ip = get_client_ip(request)
    if not verify_csrf(request, csrf_token):
        return RedirectResponse(url="/admin/approvals?error=CSRF+failed", status_code=status.HTTP_303_SEE_OTHER)

    if not current_user.has_permission("grant_permissions") and not current_user.has_permission("approve_users"):
        return templates.TemplateResponse(
            request=request,
            name="access_denied.html",
            context={
                "current_user": current_user,
                "attempted_action": "grant_permissions",
                "required_interface": "IAdministrable.can_grant_permissions()",
                "target_resource": f"User ID {user_id}",
                "active_nav": "approvals",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )

    try:
        user = auth_service.approve_user(
            user_id=user_id,
            assigned_role=role_name,
            admin_username=current_user.username,
            granted_permissions=granted_permissions or [],
            revoked_permissions=revoked_permissions or [],
            ip_address=ip,
        )
        return RedirectResponse(
            url=f"/admin/approvals?success=User+{user.username}+approved+with+custom+overrides",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        return RedirectResponse(
            url=f"/admin/approvals?error={str(exc)}",
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/approvals/{user_id}/reject")
def reject_user_action(
    user_id: int,
    request: Request,
    reason: Optional[str] = Form(""),
    csrf_token: str = Form(...),
    current_user: User = Depends(get_current_user),
    auth_service: AuthService = Depends(get_auth_service),
):
    ip = get_client_ip(request)
    if not verify_csrf(request, csrf_token):
        return RedirectResponse(url="/admin/approvals?error=CSRF+failed", status_code=status.HTTP_303_SEE_OTHER)

    if not current_user.has_permission("approve_users") and not current_user.has_permission("manage_users"):
        return templates.TemplateResponse(
            request=request,
            name="access_denied.html",
            context={
                "current_user": current_user,
                "attempted_action": "reject_user",
                "required_interface": "IAdministrable.can_approve_users()",
                "target_resource": f"User ID {user_id}",
                "active_nav": "approvals",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )

    try:
        user = auth_service.reject_user(
            user_id=user_id,
            reason=reason or "Declined by administrator.",
            admin_username=current_user.username,
            ip_address=ip,
        )
        return RedirectResponse(
            url=f"/admin/approvals?success=Registration+for+{user.username}+rejected",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        return RedirectResponse(
            url=f"/admin/approvals?error={str(exc)}",
            status_code=status.HTTP_303_SEE_OTHER,
        )


# --- User Role & Account Lifecycle Actions ---

@router.post("/users/{user_id}/role")
def change_user_role(
    user_id: int,
    request: Request,
    new_role: str = Form(...),
    csrf_token: str = Form(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    audit_service: AuditService = Depends(get_audit_service),
):
    ip = get_client_ip(request)
    if not verify_csrf(request, csrf_token):
        return RedirectResponse(url="/admin?error=CSRF+failed", status_code=status.HTTP_303_SEE_OTHER)

    if not current_user.has_permission("assign_roles"):
        audit_service.log(
            action="ROLE_ASSIGNMENT_DENIED",
            username=current_user.username,
            status="DENIED",
            user_id=current_user.id,
            resource_type="user",
            resource_id=str(user_id),
            ip_address=ip,
            details=f"Unauthorized role change attempt to '{new_role}'.",
        )
        return templates.TemplateResponse(
            request=request,
            name="access_denied.html",
            context={
                "current_user": current_user,
                "attempted_action": "assign_roles",
                "required_interface": "IAdministrable.can_assign_roles()",
                "target_resource": f"User ID {user_id}",
                "active_nav": "admin",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )

    norm_role = new_role.strip().lower()
    if norm_role not in ["viewer", "editor", "admin"]:
        return RedirectResponse(url="/admin?error=Invalid+role+specified", status_code=status.HTTP_303_SEE_OTHER)

    target_user = db.query(UserModel).filter(UserModel.id == user_id).first()
    if not target_user:
        return RedirectResponse(url="/admin?error=Target+user+not+found", status_code=status.HTTP_303_SEE_OTHER)

    old_role = target_user.role_name
    target_user.role_name = norm_role
    target_user.session_version += 1  # Invalidate token to enforce immediately
    db.commit()

    audit_service.log(
        action="ROLE_CHANGE",
        username=current_user.username,
        status="ALLOWED",
        user_id=current_user.id,
        resource_type="user",
        resource_id=str(target_user.id),
        ip_address=ip,
        details=f"Changed role of user '{target_user.username}' from '{old_role}' to '{norm_role}'.",
    )
    return RedirectResponse(
        url=f"/admin?success=Role+for+{target_user.username}+updated+to+{norm_role}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/users/{user_id}/toggle-status")
def toggle_user_active_status(
    user_id: int,
    request: Request,
    csrf_token: str = Form(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    audit_service: AuditService = Depends(get_audit_service),
):
    ip = get_client_ip(request)
    if not verify_csrf(request, csrf_token):
        return RedirectResponse(url="/admin?error=CSRF+failed", status_code=status.HTTP_303_SEE_OTHER)

    if not current_user.has_permission("manage_users"):
        audit_service.log(
            action="USER_DEACTIVATE_DENIED",
            username=current_user.username,
            status="DENIED",
            user_id=current_user.id,
            resource_type="user",
            resource_id=str(user_id),
            ip_address=ip,
            details="Unauthorized account status modification attempt.",
        )
        return templates.TemplateResponse(
            request=request,
            name="access_denied.html",
            context={
                "current_user": current_user,
                "attempted_action": "manage_users",
                "required_interface": "IAdministrable.can_manage_users()",
                "target_resource": f"User ID {user_id}",
                "active_nav": "admin",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )

    if user_id == current_user.id:
        return RedirectResponse(
            url="/admin?error=You+cannot+deactivate+your+own+administrator+account",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    target_user = db.query(UserModel).filter(UserModel.id == user_id).first()
    if not target_user:
        return RedirectResponse(url="/admin?error=Target+user+not+found", status_code=status.HTTP_303_SEE_OTHER)

    target_user.is_active = not target_user.is_active
    target_user.session_version += 1
    new_status = "active" if target_user.is_active else "deactivated"
    db.commit()

    action_label = "USER_ACTIVATE" if target_user.is_active else "USER_DEACTIVATE"
    audit_service.log(
        action=action_label,
        username=current_user.username,
        status="ALLOWED",
        user_id=current_user.id,
        resource_type="user",
        resource_id=str(target_user.id),
        ip_address=ip,
        details=f"Modified status of '{target_user.username}' to {new_status}.",
    )
    return RedirectResponse(
        url=f"/admin?success=User+{target_user.username}+is+now+{new_status}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/users/{user_id}/suspend")
def suspend_user_action(
    user_id: int,
    request: Request,
    csrf_token: str = Form(...),
    current_user: User = Depends(get_current_user),
    auth_service: AuthService = Depends(get_auth_service),
):
    ip = get_client_ip(request)
    if not verify_csrf(request, csrf_token):
        return RedirectResponse(url="/admin?error=CSRF+failed", status_code=status.HTTP_303_SEE_OTHER)

    if not current_user.has_permission("manage_users"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Permission denied")

    auth_service.suspend_user(user_id=user_id, admin_username=current_user.username, ip_address=ip)
    return RedirectResponse(url="/admin?success=User+suspended", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/users/{user_id}/reactivate")
def reactivate_user_action(
    user_id: int,
    request: Request,
    csrf_token: str = Form(...),
    current_user: User = Depends(get_current_user),
    auth_service: AuthService = Depends(get_auth_service),
):
    ip = get_client_ip(request)
    if not verify_csrf(request, csrf_token):
        return RedirectResponse(url="/admin?error=CSRF+failed", status_code=status.HTTP_303_SEE_OTHER)

    if not current_user.has_permission("manage_users"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Permission denied")

    auth_service.reactivate_user(user_id=user_id, admin_username=current_user.username, ip_address=ip)
    return RedirectResponse(url="/admin?success=User+reactivated", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/users/{user_id}/quota")
def update_user_quota_action(
    user_id: int,
    request: Request,
    quota_mb: int = Form(...),
    csrf_token: str = Form(...),
    current_user: User = Depends(get_current_user),
    auth_service: AuthService = Depends(get_auth_service),
):
    ip = get_client_ip(request)
    if not verify_csrf(request, csrf_token):
        return RedirectResponse(url="/admin?error=CSRF+failed", status_code=status.HTTP_303_SEE_OTHER)

    if not current_user.has_permission("manage_users"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Permission denied")

    auth_service.set_storage_quota(user_id=user_id, quota_mb=quota_mb, admin_username=current_user.username, ip_address=ip)
    return RedirectResponse(url=f"/admin?success=Quota+updated+to+{quota_mb}+MB", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/users/{user_id}/reset-password")
def admin_reset_password_action(
    user_id: int,
    request: Request,
    new_password: str = Form(...),
    csrf_token: str = Form(...),
    current_user: User = Depends(get_current_user),
    auth_service: AuthService = Depends(get_auth_service),
):
    ip = get_client_ip(request)
    if not verify_csrf(request, csrf_token):
        return RedirectResponse(url="/admin?error=CSRF+failed", status_code=status.HTTP_303_SEE_OTHER)

    if not current_user.has_permission("manage_users"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Permission denied")

    try:
        auth_service.admin_reset_password(
            target_user_id=user_id,
            new_password=new_password,
            admin_username=current_user.username,
            ip_address=ip,
        )
        msg = urllib.parse.quote_plus("Password successfully reset! User sessions invalidated.")
        return RedirectResponse(url=f"/admin?success={msg}", status_code=status.HTTP_303_SEE_OTHER)
    except Exception as exc:
        msg = urllib.parse.quote_plus(str(exc))
        return RedirectResponse(url=f"/admin?error={msg}", status_code=status.HTTP_303_SEE_OTHER)


# --- Audit Log CSV Export ---

@router.get("/audit/export-csv")
def export_audit_csv_action(
    request: Request,
    current_user: User = Depends(get_current_user),
    audit_service: AuditService = Depends(get_audit_service),
):
    ip = get_client_ip(request)
    if not current_user.has_permission("view_audit_log"):
        audit_service.log(
            action="CSV_EXPORT_DENIED",
            username=current_user.username,
            status="DENIED",
            user_id=current_user.id,
            resource_type="audit",
            ip_address=ip,
            details="Unauthorized CSV export attempt.",
        )
        return templates.TemplateResponse(
            request=request,
            name="access_denied.html",
            context={
                "current_user": current_user,
                "attempted_action": "view_audit_log",
                "required_interface": "IAdministrable.can_view_audit_log()",
                "target_resource": "Audit Trail CSV",
                "active_nav": "admin",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )

    csv_data = audit_service.export_csv()
    audit_service.log(
        action="CSV_EXPORT",
        username=current_user.username,
        status="ALLOWED",
        user_id=current_user.id,
        resource_type="audit",
        ip_address=ip,
        details="Exported audit trail to CSV.",
    )
    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="vaultshare_audit_trail.csv"'},
    )
