"""
File management, encrypted streaming, sharing, polymorphic authorization,
and Encryption Center endpoints.
"""
import io
import urllib.parse
from typing import Optional
from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, Response, UploadFile, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.templating import Jinja2Templates
from web.dependencies import (
    get_audit_service,
    get_auth_service,
    get_client_ip,
    get_current_user,
    get_current_user_optional,
    get_file_service,
    get_or_create_csrf_token,
    verify_csrf,
)
from services.audit_service import AuditService
from services.auth_service import AuthService
from services.file_service import FileService
from core.roles import User
from core.encryption import FernetEncryptionService, compute_sha256, resolve_encryption_key
from database.models import FileModel

router = APIRouter(tags=["files"])
templates = Jinja2Templates(directory="web/templates")


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(
    request: Request,
    current_user: User = Depends(get_current_user),
    file_service: FileService = Depends(get_file_service),
    auth_service: Optional[AuthService] = Depends(get_auth_service),
    success: Optional[str] = None,
    error: Optional[str] = None,
):
    files = file_service.list_accessible_files(current_user)
    total_size = sum(f.size_bytes for f in files)
    can_upload = current_user.has_permission("upload")
    analytics = file_service.get_analytics(current_user)
    storage_stats = file_service.get_storage_stats(current_user)
    pending_count = auth_service.get_pending_count() if (isinstance(auth_service, AuthService) and current_user.role_name == "admin") else 0
    csrf_token = get_or_create_csrf_token(request)

    response = templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "current_user": current_user,
            "files": files,
            "total_size_bytes": total_size,
            "can_upload": can_upload,
            "analytics": analytics,
            "storage_stats": storage_stats,
            "pending_count": pending_count,
            "csrf_token": csrf_token,
            "active_nav": "dashboard",
            "success_msg": success,
            "error_msg": error,
        },
    )
    response.set_cookie("csrf_token", csrf_token, httponly=False, samesite="lax")
    return response


# --- Encryption Center Endpoints ---

@router.get("/encryption-center", response_class=HTMLResponse)
def encryption_center_page(
    request: Request,
    current_user: User = Depends(get_current_user),
    file_service: FileService = Depends(get_file_service),
    auth_service: AuthService = Depends(get_auth_service),
    audit_service: AuditService = Depends(get_audit_service),
    success: Optional[str] = None,
    error: Optional[str] = None,
):
    ip = get_client_ip(request)

    # Polymorphic access check
    if not current_user.has_permission("encrypt") and current_user.role_name not in ["editor", "admin"]:
        audit_service.log(
            action="CRYPTO_CENTER_DENIED",
            username=current_user.username,
            status="DENIED",
            user_id=current_user.id,
            resource_type="crypto",
            ip_address=ip,
            details=f"Role '{current_user.role_name}' attempted unauthorized access to Encryption Center.",
        )
        return templates.TemplateResponse(
            request=request,
            name="access_denied.html",
            context={
                "current_user": current_user,
                "attempted_action": "crypto_center_access",
                "required_interface": "ICryptoOperable.can_encrypt()",
                "target_resource": "Encryption Center",
                "active_nav": "crypto",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )

    files = file_service.list_accessible_files(current_user)
    pending_count = auth_service.get_pending_count() if current_user.role_name == "admin" else 0
    csrf_token = get_or_create_csrf_token(request)

    response = templates.TemplateResponse(
        request=request,
        name="encryption_center.html",
        context={
            "current_user": current_user,
            "files": files,
            "pending_count": pending_count,
            "csrf_token": csrf_token,
            "active_nav": "crypto",
            "success_msg": success,
            "error_msg": error,
        },
    )
    response.set_cookie("csrf_token", csrf_token, httponly=False, samesite="lax")
    return response


@router.post("/files/{file_id}/encrypt")
def encrypt_file_action(
    file_id: str,
    request: Request,
    csrf_token: str = Form(...),
    current_user: User = Depends(get_current_user),
    file_service: FileService = Depends(get_file_service),
):
    ip = get_client_ip(request)
    if not verify_csrf(request, csrf_token):
        return RedirectResponse(url="/encryption-center?error=CSRF+failed", status_code=status.HTTP_303_SEE_OTHER)

    try:
        file_service.encrypt_file_now(user=current_user, file_id=file_id, ip_address=ip)
        msg = urllib.parse.quote_plus("Document successfully re-encrypted with active Fernet key.")
        return RedirectResponse(url=f"/encryption-center?success={msg}", status_code=status.HTTP_303_SEE_OTHER)
    except PermissionError:
        return templates.TemplateResponse(
            request=request,
            name="access_denied.html",
            context={
                "current_user": current_user,
                "attempted_action": "encrypt_file",
                "required_interface": "ICryptoOperable.can_encrypt()",
                "target_resource": f"File UUID: {file_id}",
                "active_nav": "crypto",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )
    except Exception as exc:
        msg = urllib.parse.quote_plus(str(exc))
        return RedirectResponse(url=f"/encryption-center?error={msg}", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/files/{file_id}/preview")
def preview_file_action(
    file_id: str,
    request: Request,
    key: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    file_service: FileService = Depends(get_file_service),
):
    ip = get_client_ip(request)
    try:
        data = file_service.preview_file(user=current_user, file_id=file_id, ip_address=ip, key=key)
        return JSONResponse(data)
    except PermissionError:
        return JSONResponse({"error": "Access Denied: Missing read permission for preview."}, status_code=403)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


# --- File Upload, Download, Replace, Delete, Share ---

@router.post("/files/upload")
def upload_file_action(
    request: Request,
    file: UploadFile = File(...),
    csrf_token: str = Form(...),
    custom_key: Optional[str] = Form(None),
    key_hint: Optional[str] = Form(None),
    current_user: User = Depends(get_current_user),
    file_service: FileService = Depends(get_file_service),
    audit_service: AuditService = Depends(get_audit_service),
):
    ip = get_client_ip(request)
    if not verify_csrf(request, csrf_token):
        return RedirectResponse(
            url="/dashboard?error=Security+CSRF+verification+failed",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    # Polymorphic authorization check
    if not current_user.has_permission("upload"):
        audit_service.log(
            action="FILE_UPLOAD_DENIED",
            username=current_user.username,
            status="DENIED",
            user_id=current_user.id,
            resource_type="file",
            ip_address=ip,
            details=f"Role '{current_user.role_name}' attempted upload without IWritable capability.",
        )
        return templates.TemplateResponse(
            request=request,
            name="access_denied.html",
            context={
                "current_user": current_user,
                "attempted_action": "upload_file",
                "required_interface": "IWritable.can_upload()",
                "target_resource": file.filename or "New Upload",
                "active_nav": "dashboard",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )

    try:
        content = file.file.read()
        file_service.upload_file(
            user=current_user,
            file_bytes=content,
            original_filename=file.filename or "uploaded.dat",
            mime_type=file.content_type or "application/octet-stream",
            ip_address=ip,
            custom_key=custom_key,
            key_hint=key_hint,
        )
        mode_str = "with custom key" if custom_key else "with system key"
        msg = urllib.parse.quote_plus(f"File '{file.filename}' securely encrypted ({mode_str}) and saved.")
        return RedirectResponse(url=f"/dashboard?success={msg}", status_code=status.HTTP_303_SEE_OTHER)
    except Exception as exc:
        msg = urllib.parse.quote_plus(str(exc))
        return RedirectResponse(url=f"/dashboard?error={msg}", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/files/{file_id}/download")
def download_file_action(
    file_id: str,
    request: Request,
    key: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    file_service: FileService = Depends(get_file_service),
    audit_service: AuditService = Depends(get_audit_service),
):
    ip = get_client_ip(request)
    try:
        decrypted_bytes, file_meta = file_service.download_file(
            user=current_user,
            file_id=file_id,
            ip_address=ip,
            key=key,
        )

        headers = {
            "Content-Disposition": f'attachment; filename="{file_meta.original_filename}"',
            "X-Content-Type-Options": "nosniff",
            "X-SHA256-Checksum": file_meta.checksum_sha256,
        }
        return StreamingResponse(
            io.BytesIO(decrypted_bytes),
            media_type=file_meta.mime_type or "application/octet-stream",
            headers=headers,
        )
    except PermissionError as exc:
        return templates.TemplateResponse(
            request=request,
            name="access_denied.html",
            context={
                "current_user": current_user,
                "attempted_action": "download_file",
                "required_interface": "IReadable.can_download()",
                "target_resource": f"File UUID: {file_id}",
                "active_nav": "dashboard",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )
    except Exception as exc:
        msg = urllib.parse.quote_plus(str(exc))
        return RedirectResponse(url=f"/dashboard?error={msg}", status_code=status.HTTP_303_SEE_OTHER)



@router.post("/files/{file_id}/replace")
def replace_file_action(
    file_id: str,
    request: Request,
    file: UploadFile = File(...),
    csrf_token: str = Form(...),
    current_user: User = Depends(get_current_user),
    file_service: FileService = Depends(get_file_service),
    audit_service: AuditService = Depends(get_audit_service),
):
    ip = get_client_ip(request)
    if not verify_csrf(request, csrf_token):
        return RedirectResponse(url="/dashboard?error=CSRF+failed", status_code=status.HTTP_303_SEE_OTHER)

    try:
        new_content = file.file.read()
        file_service.edit_file(
            user=current_user,
            file_id=file_id,
            new_bytes=new_content,
            new_filename=file.filename,
            ip_address=ip,
        )
        msg = urllib.parse.quote_plus("File content replaced and re-encrypted successfully.")
        return RedirectResponse(url=f"/dashboard?success={msg}", status_code=status.HTTP_303_SEE_OTHER)
    except PermissionError:
        return templates.TemplateResponse(
            request=request,
            name="access_denied.html",
            context={
                "current_user": current_user,
                "attempted_action": "edit_replace_file",
                "required_interface": "IWritable.can_edit()",
                "target_resource": f"File UUID: {file_id}",
                "active_nav": "dashboard",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )
    except Exception as exc:
        msg = urllib.parse.quote_plus(str(exc))
        return RedirectResponse(url=f"/dashboard?error={msg}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/files/{file_id}/delete")
def delete_file_action(
    file_id: str,
    request: Request,
    csrf_token: str = Form(...),
    current_user: User = Depends(get_current_user),
    file_service: FileService = Depends(get_file_service),
    audit_service: AuditService = Depends(get_audit_service),
):
    ip = get_client_ip(request)
    if not verify_csrf(request, csrf_token):
        return RedirectResponse(url="/dashboard?error=CSRF+failed", status_code=status.HTTP_303_SEE_OTHER)

    try:
        file_service.delete_file(user=current_user, file_id=file_id, ip_address=ip)
        msg = urllib.parse.quote_plus("File permanently deleted from encrypted vault.")
        return RedirectResponse(url=f"/dashboard?success={msg}", status_code=status.HTTP_303_SEE_OTHER)
    except PermissionError:
        return templates.TemplateResponse(
            request=request,
            name="access_denied.html",
            context={
                "current_user": current_user,
                "attempted_action": "delete_file",
                "required_interface": "IWritable.can_delete()",
                "target_resource": f"File UUID: {file_id}",
                "active_nav": "dashboard",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )
    except Exception as exc:
        msg = urllib.parse.quote_plus(str(exc))
        return RedirectResponse(url=f"/dashboard?error={msg}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/files/{file_id}/share")
def share_file_action(
    file_id: str,
    request: Request,
    target_username: str = Form(...),
    permission: str = Form("view"),
    csrf_token: str = Form(...),
    current_user: User = Depends(get_current_user),
    file_service: FileService = Depends(get_file_service),
):
    ip = get_client_ip(request)
    if not verify_csrf(request, csrf_token):
        return RedirectResponse(url="/dashboard?error=CSRF+failed", status_code=status.HTTP_303_SEE_OTHER)

    try:
        file_service.share_file(
            user=current_user,
            file_id=file_id,
            target_username=target_username,
            permission=permission,
            ip_address=ip,
        )
        msg = urllib.parse.quote_plus(f"File shared with {target_username} ({permission.upper()}).")
        return RedirectResponse(url=f"/dashboard?success={msg}", status_code=status.HTTP_303_SEE_OTHER)
    except PermissionError:
        return templates.TemplateResponse(
            request=request,
            name="access_denied.html",
            context={
                "current_user": current_user,
                "attempted_action": "share_file",
                "required_interface": "IShareable.can_share()",
                "target_resource": f"File UUID: {file_id}",
                "active_nav": "dashboard",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )
    except Exception as exc:
        msg = urllib.parse.quote_plus(str(exc))
        return RedirectResponse(url=f"/dashboard?error={msg}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/files/{file_id}/deploy-public")
def deploy_public_link_action(
    file_id: str,
    request: Request,
    csrf_token: str = Form(...),
    current_user: User = Depends(get_current_user),
    file_service: FileService = Depends(get_file_service),
    audit_service: AuditService = Depends(get_audit_service),
):
    """
    Attempt to deploy a public anonymous link for an encrypted vault file.
    Restricted to Admin (IAdministrable).
    If an Editor or Viewer attempts this, server rejects with Access Denied (403) and registers audit telemetry.
    """
    ip = get_client_ip(request)
    if not verify_csrf(request, csrf_token):
        return RedirectResponse(url="/dashboard?error=CSRF+failed", status_code=status.HTTP_303_SEE_OTHER)

    file_record = file_service.db.query(FileModel).filter(FileModel.id == file_id).first()
    resource_name = file_record.original_filename if file_record else f"File UUID {file_id}"

    # Polymorphic permission check
    if not current_user.has_permission("deploy_public_link", resource=file_record):
        audit_service.log(
            action="PUBLIC_LINK_DEPLOY_DENIED",
            username=current_user.username,
            status="DENIED",
            user_id=current_user.id,
            resource_type="file",
            resource_id=file_id,
            ip_address=ip,
            details=f"User with role '{current_user.role_name}' attempted unauthorized public link deployment on '{resource_name}'.",
        )
        return templates.TemplateResponse(
            request=request,
            name="access_denied.html",
            context={
                "current_user": current_user,
                "attempted_action": "deploy_public_link",
                "required_interface": "IAdministrable.can_deploy_public_link()",
                "target_resource": f"{resource_name} (Storage UUID: {file_id})",
                "active_nav": "dashboard",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )

    # If Admin, grant and log
    if file_record:
        file_record.is_public = True
        file_service.db.commit()

    audit_service.log(
        action="PUBLIC_LINK_DEPLOYED",
        username=current_user.username,
        status="ALLOWED",
        user_id=current_user.id,
        resource_type="file",
        resource_id=file_id,
        ip_address=ip,
        details=f"Admin deployed public access link for '{resource_name}'.",
    )
    msg = urllib.parse.quote_plus(f"Public link active! Shareable URL: /public/{file_id}")
    return RedirectResponse(
        url=f"/dashboard?success={msg}&deployed_public_id={file_id}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/files/{file_id}/revoke-public")
def revoke_public_link_action(
    file_id: str,
    request: Request,
    csrf_token: str = Form(...),
    current_user: User = Depends(get_current_user),
    file_service: FileService = Depends(get_file_service),
    audit_service: AuditService = Depends(get_audit_service),
):
    ip = get_client_ip(request)
    if not verify_csrf(request, csrf_token):
        return RedirectResponse(url="/dashboard?error=CSRF+failed", status_code=status.HTTP_303_SEE_OTHER)

    try:
        file_service.revoke_public_link(user=current_user, file_id=file_id, ip_address=ip)
        audit_service.log(
            action="PUBLIC_LINK_REVOKED",
            username=current_user.username,
            status="SUCCESS",
            user_id=current_user.id,
            resource_type="file",
            resource_id=file_id,
            ip_address=ip,
            details=f"Admin revoked public access link for file {file_id}.",
        )
        msg = urllib.parse.quote_plus("Public link revoked. Document returned to restricted access.")
        return RedirectResponse(url=f"/dashboard?success={msg}", status_code=status.HTTP_303_SEE_OTHER)
    except PermissionError:
        return templates.TemplateResponse(
            request=request,
            name="access_denied.html",
            context={
                "current_user": current_user,
                "attempted_action": "revoke_public_link",
                "required_interface": "IAdministrable.can_deploy_public_link()",
                "target_resource": f"File UUID: {file_id}",
                "active_nav": "dashboard",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )
    except Exception as exc:
        msg = urllib.parse.quote_plus(str(exc))
        return RedirectResponse(url=f"/dashboard?error={msg}", status_code=status.HTTP_303_SEE_OTHER)


# --- Star Mark (Favorites / Admin Priority) Action ---

@router.post("/files/{file_id}/star")
def toggle_star_action(
    file_id: str,
    request: Request,
    csrf_token: str = Form(...),
    current_user: User = Depends(get_current_user),
    file_service: FileService = Depends(get_file_service),
):
    ip = get_client_ip(request)
    referer = request.headers.get("referer", "/dashboard")
    base_referer = referer.split("?")[0]
    if not base_referer or base_referer.endswith("/star"):
        base_referer = "/dashboard"

    if not verify_csrf(request, csrf_token):
        return RedirectResponse(url=f"{base_referer}?error=CSRF+failed", status_code=status.HTTP_303_SEE_OTHER)

    try:
        file_record = file_service.toggle_star_file(user=current_user, file_id=file_id, ip_address=ip)
        star_str = "Starred ⭐ (Prioritized)" if file_record.is_starred else "Unstarred"
        msg = urllib.parse.quote_plus(f"File '{file_record.original_filename}' is now {star_str}.")
        return RedirectResponse(url=f"{base_referer}?success={msg}", status_code=status.HTTP_303_SEE_OTHER)
    except Exception as exc:
        msg = urllib.parse.quote_plus(str(exc))
        return RedirectResponse(url=f"{base_referer}?error={msg}", status_code=status.HTTP_303_SEE_OTHER)


# --- Cryptographic Studio & Playground Action ---

@router.post("/crypto/playground")
def crypto_playground_action(
    request: Request,
    mode: str = Form("encrypt"),  # "encrypt" or "decrypt"
    payload_text: str = Form(...),
    secret_key: str = Form(...),
    csrf_token: str = Form(...),
    current_user: User = Depends(get_current_user),
):
    if not verify_csrf(request, csrf_token):
        return JSONResponse({"status": "error", "message": "CSRF validation failed"}, status_code=403)

    try:
        derived_key = resolve_encryption_key(secret_key)
        crypto = FernetEncryptionService(key=derived_key)

        if mode == "encrypt":
            plain_bytes = payload_text.encode("utf-8")
            cipher_bytes = crypto.encrypt(plain_bytes)
            return JSONResponse({
                "status": "success",
                "mode": "encrypt",
                "result": cipher_bytes.decode("latin-1"),
                "checksum": compute_sha256(plain_bytes),
                "key_used": derived_key[:12] + "...",
            })
        else:
            token_bytes = payload_text.strip().encode("latin-1")
            plain_bytes = crypto.decrypt(token_bytes)
            return JSONResponse({
                "status": "success",
                "mode": "decrypt",
                "result": plain_bytes.decode("utf-8", errors="replace"),
                "checksum": compute_sha256(plain_bytes),
                "key_used": derived_key[:12] + "...",
            })
    except Exception as exc:
        return JSONResponse({"status": "error", "message": str(exc)}, status_code=400)


# --- Public Anonymous File Access Routes ---

@router.get("/public/{file_id}", response_class=HTMLResponse)
def public_file_page(
    file_id: str,
    request: Request,
    key: Optional[str] = None,
    file_service: FileService = Depends(get_file_service),
    current_user: Optional[User] = Depends(get_current_user_optional),
):
    ip = get_client_ip(request)
    try:
        preview_data = file_service.public_preview(file_id=file_id, ip_address=ip, key=key)
        return templates.TemplateResponse(
            request=request,
            name="public_file.html",
            context={
                "current_user": current_user,
                "file": preview_data,
                "file_id": file_id,
                "key_param": key or "",
            },
        )
    except PermissionError:
        return templates.TemplateResponse(
            request=request,
            name="access_denied.html",
            context={
                "current_user": current_user,
                "attempted_action": "public_file_access",
                "required_interface": "FileModel.is_public == True",
                "target_resource": f"Public File UUID: {file_id}",
                "active_nav": "dashboard",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))


@router.get("/public/{file_id}/download")
def public_download_action(
    file_id: str,
    request: Request,
    key: Optional[str] = None,
    file_service: FileService = Depends(get_file_service),
):
    ip = get_client_ip(request)
    try:
        decrypted_bytes, file_meta = file_service.get_public_file(file_id=file_id, ip_address=ip, key=key)
        headers = {
            "Content-Disposition": f'attachment; filename="{file_meta.original_filename}"',
            "X-Content-Type-Options": "nosniff",
            "X-SHA256-Checksum": file_meta.checksum_sha256,
        }
        return StreamingResponse(
            io.BytesIO(decrypted_bytes),
            media_type=file_meta.mime_type or "application/octet-stream",
            headers=headers,
        )
    except PermissionError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access Denied: File is not configured for public access.",
        )
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))


@router.get("/public/{file_id}/preview")
def public_preview_action(
    file_id: str,
    request: Request,
    key: Optional[str] = None,
    file_service: FileService = Depends(get_file_service),
):
    ip = get_client_ip(request)
    try:
        data = file_service.public_preview(file_id=file_id, ip_address=ip, key=key)
        return JSONResponse(data)
    except PermissionError:
        return JSONResponse({"error": "Access Denied: Missing public authorization."}, status_code=403)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)

