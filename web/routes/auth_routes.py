"""
Authentication and registration routes.
"""
import urllib.parse
from typing import Optional
from fastapi import APIRouter, Depends, Form, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from web.dependencies import (
    get_auth_service,
    get_client_ip,
    get_current_user,
    get_current_user_optional,
    get_or_create_csrf_token,
    verify_csrf,
)
from services.auth_service import AuthService
from core.roles import User

router = APIRouter(tags=["auth"])
templates = Jinja2Templates(directory="web/templates")


@router.get("/login", response_class=HTMLResponse)
def login_page(
    request: Request,
    current_user: Optional[User] = Depends(get_current_user_optional),
    msg: Optional[str] = None,
):
    if current_user:
        return RedirectResponse(url="/dashboard", status_code=status.HTTP_302_FOUND)

    csrf_token = get_or_create_csrf_token(request)
    response = templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "current_user": None,
            "csrf_token": csrf_token,
            "error": msg,
        },
    )
    response.set_cookie(
        "csrf_token",
        csrf_token,
        httponly=False,
        samesite="lax",
        secure=False,
    )
    return response


@router.post("/login")
def login_action(
    request: Request,
    response: Response,
    username: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(...),
    auth_service: AuthService = Depends(get_auth_service),
):
    if not verify_csrf(request, csrf_token):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "current_user": None,
                "csrf_token": get_or_create_csrf_token(request),
                "error": "Security validation failed: Invalid CSRF token.",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )

    ip = get_client_ip(request)
    user_model, error = auth_service.authenticate_user(username, password, ip_address=ip)
    if error or not user_model:
        if error == "ACCOUNT_PENDING":
            return RedirectResponse(
                url=f"/waiting-approval?username={urllib.parse.quote_plus(username)}",
                status_code=status.HTTP_302_FOUND,
            )
        err_msg = error or "Authentication failed."
        if err_msg.startswith("ACCOUNT_REJECTED:"):
            reason = err_msg.split(":", 1)[1]
            err_msg = f"Your registration request was rejected by an administrator. Reason: {reason}"
        elif err_msg == "ACCOUNT_SUSPENDED":
            err_msg = "Your account has been suspended by an administrator."

        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "current_user": None,
                "csrf_token": get_or_create_csrf_token(request),
                "error": err_msg,
            },
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    # Generate JWT
    token = auth_service.create_access_token(
        user_id=user_model.id,
        username=user_model.username,
        role_name=user_model.role_name,
        session_version=user_model.session_version,
    )

    redirect = RedirectResponse(url="/dashboard", status_code=status.HTTP_302_FOUND)
    redirect.set_cookie(
        "access_token",
        token,
        httponly=True,
        samesite="lax",
        secure=False,
        max_age=60 * 60 * 8,
    )
    return redirect


@router.get("/waiting-approval", response_class=HTMLResponse)
def waiting_approval_page(
    request: Request,
    username: Optional[str] = None,
):
    return templates.TemplateResponse(
        request=request,
        name="waiting_approval.html",
        context={
            "current_user": None,
            "username": username or "New Registrant",
        },
    )


@router.get("/register", response_class=HTMLResponse)
def register_page(
    request: Request,
    current_user: Optional[User] = Depends(get_current_user_optional),
):
    if current_user:
        return RedirectResponse(url="/dashboard", status_code=status.HTTP_302_FOUND)

    csrf_token = get_or_create_csrf_token(request)
    response = templates.TemplateResponse(
        request=request,
        name="register.html",
        context={
            "current_user": None,
            "csrf_token": csrf_token,
            "error": None,
        },
    )
    response.set_cookie("csrf_token", csrf_token, httponly=False, samesite="lax")
    return response


@router.post("/register")
def register_action(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    role_name: str = Form("viewer"),
    csrf_token: str = Form(...),
    auth_service: AuthService = Depends(get_auth_service),
):
    if not verify_csrf(request, csrf_token):
        return templates.TemplateResponse(
            request=request,
            name="register.html",
            context={
                "current_user": None,
                "csrf_token": get_or_create_csrf_token(request),
                "error": "Security validation failed: Invalid CSRF token.",
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )

    sanitized_role = "editor" if role_name.lower() == "editor" else "viewer"

    ip = get_client_ip(request)
    user_model, error = auth_service.register_user(
        username=username,
        email=email,
        password=password,
        role_name=sanitized_role,
        status="PENDING",
        ip_address=ip,
    )

    if error or not user_model:
        return templates.TemplateResponse(
            request=request,
            name="register.html",
            context={
                "current_user": None,
                "csrf_token": get_or_create_csrf_token(request),
                "error": error,
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    # User registration is PENDING admin approval - redirect to waiting screen
    return RedirectResponse(
        url=f"/waiting-approval?username={urllib.parse.quote_plus(user_model.username)}",
        status_code=status.HTTP_302_FOUND,
    )


@router.get("/logout")
def logout_action():
    redirect = RedirectResponse(
        url="/login?msg=You+have+been+logged+out+safely",
        status_code=status.HTTP_302_FOUND,
    )
    redirect.delete_cookie("access_token")
    return redirect


@router.post("/auth/change-password")
def change_password_action(
    request: Request,
    current_password: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
    csrf_token: str = Form(...),
    current_user: User = Depends(get_current_user),
    auth_service: AuthService = Depends(get_auth_service),
):
    ip = get_client_ip(request)
    referer = request.headers.get("referer", "/dashboard")
    base_referer = referer.split("?")[0]
    if not base_referer or base_referer.endswith("/auth/change-password"):
        base_referer = "/dashboard"

    if not verify_csrf(request, csrf_token):
        return RedirectResponse(
            url=f"{base_referer}?error=Security+CSRF+verification+failed",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    try:
        updated_user = auth_service.change_password(
            user_id=current_user.id,
            current_password=current_password,
            new_password=new_password,
            confirm_password=confirm_password,
            ip_address=ip,
        )
        # Create fresh JWT with updated session_version so the user stays seamlessly logged in!
        fresh_token = auth_service.create_access_token(
            user_id=updated_user.id,
            username=updated_user.username,
            role_name=updated_user.role_name,
            session_version=updated_user.session_version,
        )
        msg = urllib.parse.quote_plus("Password changed successfully! Authenticated session updated.")
        res = RedirectResponse(url=f"{base_referer}?success={msg}", status_code=status.HTTP_303_SEE_OTHER)
        res.set_cookie(
            "access_token",
            fresh_token,
            httponly=True,
            samesite="lax",
            secure=False,
            max_age=60 * 60 * 8,
        )
        return res
    except Exception as exc:
        msg = urllib.parse.quote_plus(str(exc))
        return RedirectResponse(url=f"{base_referer}?error={msg}", status_code=status.HTTP_303_SEE_OTHER)

