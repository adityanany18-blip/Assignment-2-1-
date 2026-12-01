"""
FastAPI dependencies for VaultShare.
Provides database sessions, service instances, CSRF token handling,
and polymorphic current user authentication via UserFactory with approval state enforcement.
"""
import secrets
from typing import Generator, Optional
from fastapi import Depends, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session
from core.factory import UserFactory
from core.roles import User
from database.session import SessionLocal, get_db
from database.models import UserModel
from services.audit_service import AuditService
from services.auth_service import AuthService
from services.file_service import FileService


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"


def get_audit_service(db: Session = Depends(get_db)) -> AuditService:
    return AuditService(db)


def get_auth_service(
    db: Session = Depends(get_db),
    audit: AuditService = Depends(get_audit_service),
) -> AuthService:
    return AuthService(db, audit)


def get_file_service(
    db: Session = Depends(get_db),
    audit: AuditService = Depends(get_audit_service),
) -> FileService:
    return FileService(db, audit_service=audit)


def get_or_create_csrf_token(request: Request) -> str:
    token = request.cookies.get("csrf_token")
    if not token:
        token = secrets.token_hex(24)
    return token


def verify_csrf(request: Request, csrf_token: Optional[str] = None) -> bool:
    cookie_token = request.cookies.get("csrf_token")
    if not cookie_token:
        return False
    submitted_token = csrf_token or request.headers.get("X-CSRF-Token")
    if not submitted_token:
        return False
    return secrets.compare_digest(cookie_token, submitted_token)


def get_current_user_optional(
    request: Request,
    db: Session = Depends(get_db),
    auth: AuthService = Depends(get_auth_service),
) -> Optional[User]:
    token = request.cookies.get("access_token")
    if not token:
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()
    if not token:
        token = request.query_params.get("token")

    if not token:
        return None

    payload = auth.decode_access_token(token)
    if not payload or "sub" not in payload:
        return None

    try:
        user_id = int(payload["sub"])
    except (ValueError, TypeError):
        return None

    orm_user = db.query(UserModel).filter(UserModel.id == user_id).first()
    if not orm_user:
        return None

    # Enforce Approval State: Only APPROVED users can browse the system
    if orm_user.status != "APPROVED":
        return None

    # Enforce Session Invalidation via session_version
    token_version = payload.get("session_version", 1)
    if token_version != orm_user.session_version:
        return None

    return UserFactory.from_orm(orm_user)


def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
    auth: AuthService = Depends(get_auth_service),
) -> User:
    user = get_current_user_optional(request, db, auth)
    if not user:
        accept = request.headers.get("accept", "")
        if "text/html" in accept:
            raise HTTPException(
                status_code=status.HTTP_307_TEMPORARY_REDIRECT,
                headers={"Location": "/login?msg=Please+sign+in+to+continue"},
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Missing, expired, or unapproved token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user
