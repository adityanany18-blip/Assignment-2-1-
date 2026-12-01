"""
Authentication Service for VaultShare.
Handles bcrypt hashing, JWT tokens with session versions, password strength validation,
brute-force rate limiting, and the Admin Approval Workflow.
"""
import os
import re
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Set, Tuple
import bcrypt
import jwt
from sqlalchemy.orm import Session
from database.models import UserModel, UserOverrideModel
from services.audit_service import AuditService

SECRET_KEY = os.getenv("SECRET_KEY", "vaultshare-secure-production-ready-jwt-secret-key-2026")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 8  # 8 hours


class RateLimiter:
    """In-memory sliding-window rate limiter for brute-force protection."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 300):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._failures: Dict[str, List[float]] = defaultdict(list)

    def is_rate_limited(self, identifier: str) -> Tuple[bool, int]:
        now = time.time()
        timestamps = [ts for ts in self._failures[identifier] if now - ts < self.window_seconds]
        self._failures[identifier] = timestamps

        if len(timestamps) >= self.max_attempts:
            oldest = timestamps[0]
            remaining = int(self.window_seconds - (now - oldest))
            return True, max(1, remaining)
        return False, 0

    def record_failure(self, identifier: str) -> None:
        self._failures[identifier].append(time.time())

    def reset(self, identifier: str) -> None:
        self._failures.pop(identifier, None)


login_rate_limiter = RateLimiter(max_attempts=5, window_seconds=300)


class AuthService:
    """Authentication, authorization status lifecycle, and approval workflow."""

    def __init__(self, db: Session, audit_service: Optional[AuditService] = None):
        self.db = db
        self.audit = audit_service or AuditService(db)

    @staticmethod
    def validate_password_strength(password: str) -> Tuple[bool, Optional[str]]:
        if not password or len(password) < 8:
            return False, "Password must be at least 8 characters long."
        if not re.search(r"[A-Z]", password):
            return False, "Password must include at least one uppercase letter (A-Z)."
        if not re.search(r"[a-z]", password):
            return False, "Password must include at least one lowercase letter (a-z)."
        if not re.search(r"\d", password):
            return False, "Password must include at least one digit (0-9)."
        if not re.search(r"[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~`]", password):
            return False, "Password must include at least one special character (!@#$%^&*...)."
        return True, None

    @staticmethod
    def hash_password(password: str) -> str:
        salt = bcrypt.gensalt(rounds=12)
        hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
        return hashed.decode("utf-8")

    @staticmethod
    def verify_password(plain_password: str, hashed_password: str) -> bool:
        try:
            return bcrypt.checkpw(
                plain_password.encode("utf-8"),
                hashed_password.encode("utf-8"),
            )
        except Exception:
            return False

    def create_access_token(
        self,
        user_id: int,
        username: str,
        role_name: str,
        session_version: int = 1,
    ) -> str:
        expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
        payload = {
            "sub": str(user_id),
            "username": username,
            "role": role_name,
            "session_version": session_version,
            "exp": expire,
            "iat": datetime.now(timezone.utc),
        }
        return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

    def decode_access_token(self, token: str) -> Optional[Dict]:
        try:
            return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        except jwt.PyJWTError:
            return None

    def authenticate_user(
        self,
        username_or_email: str,
        password: str,
        ip_address: str = "127.0.0.1",
    ) -> Tuple[Optional[UserModel], Optional[str]]:
        clean_identifier = username_or_email.strip().lower()

        rate_key = f"{ip_address}:{clean_identifier}"
        is_limited, remaining_secs = login_rate_limiter.is_rate_limited(rate_key)
        if is_limited:
            self.audit.log(
                action="LOGIN_RATE_LIMITED",
                username=clean_identifier,
                status="DENIED",
                ip_address=ip_address,
                details=f"Rate limit triggered. Locked for {remaining_secs}s.",
            )
            return None, f"Too many failed login attempts. Please wait {remaining_secs} seconds."

        user = (
            self.db.query(UserModel)
            .filter(
                (UserModel.username.ilike(clean_identifier))
                | (UserModel.email.ilike(clean_identifier))
            )
            .first()
        )

        if not user or not self.verify_password(password, user.password_hash):
            login_rate_limiter.record_failure(rate_key)
            self.audit.log(
                action="LOGIN_FAILED",
                username=clean_identifier,
                status="DENIED",
                user_id=user.id if user else None,
                ip_address=ip_address,
                details="Invalid credentials supplied.",
            )
            return None, "Invalid username/email or password."

        # Admin Approval Workflow Status Checks
        if user.status == "PENDING":
            self.audit.log(
                action="LOGIN_PENDING_BLOCKED",
                username=user.username,
                status="DENIED",
                user_id=user.id,
                ip_address=ip_address,
                details="Pending registration awaiting administrator approval.",
            )
            return None, "ACCOUNT_PENDING"

        if user.status == "REJECTED":
            self.audit.log(
                action="LOGIN_REJECTED_BLOCKED",
                username=user.username,
                status="DENIED",
                user_id=user.id,
                ip_address=ip_address,
                details=f"Account was rejected. Reason: {user.rejection_reason}",
            )
            return None, f"ACCOUNT_REJECTED:{user.rejection_reason or 'Registration request declined by administrator.'}"

        if user.status == "SUSPENDED":
            self.audit.log(
                action="LOGIN_SUSPENDED_BLOCKED",
                username=user.username,
                status="DENIED",
                user_id=user.id,
                ip_address=ip_address,
                details="Suspended account attempted login.",
            )
            return None, "ACCOUNT_SUSPENDED"

        login_rate_limiter.reset(rate_key)
        self.audit.log(
            action="LOGIN_SUCCESS",
            username=user.username,
            status="ALLOWED",
            user_id=user.id,
            ip_address=ip_address,
            details=f"Authenticated as role '{user.role_name}'.",
        )
        return user, None

    def register_user(
        self,
        username: str,
        email: str,
        password: str,
        role_name: str = "viewer",
        status: str = "PENDING",  # Default is PENDING requiring Admin approval
        ip_address: str = "127.0.0.1",
    ) -> Tuple[Optional[UserModel], Optional[str]]:
        clean_username = username.strip()
        clean_email = email.strip().lower()

        if not clean_username or len(clean_username) < 3:
            return None, "Username must be at least 3 characters."
        if not re.match(r"^[a-zA-Z0-9_.-]+$", clean_username):
            return None, "Username contains invalid characters."

        is_valid_pw, pw_err = self.validate_password_strength(password)
        if not is_valid_pw:
            return None, pw_err

        existing = (
            self.db.query(UserModel)
            .filter(
                (UserModel.username.ilike(clean_username))
                | (UserModel.email.ilike(clean_email))
            )
            .first()
        )
        if existing:
            return None, "A user with that username or email already exists."

        hashed = self.hash_password(password)
        new_user = UserModel(
            username=clean_username,
            email=clean_email,
            password_hash=hashed,
            role_name=role_name.lower(),
            status=status.upper(),
            has_seen_welcome=False,
            session_version=1,
        )
        self.db.add(new_user)
        self.db.commit()
        self.db.refresh(new_user)

        self.audit.log(
            action="USER_REGISTER_SUBMITTED",
            username=new_user.username,
            status="ALLOWED",
            user_id=new_user.id,
            resource_type="approval",
            ip_address=ip_address,
            details=f"User submitted registration (Requested role: {role_name}, Status: {status}).",
        )
        return new_user, None

    # --- Admin Approval Workflow Methods ---

    def get_pending_users(self) -> List[UserModel]:
        return (
            self.db.query(UserModel)
            .filter(UserModel.status == "PENDING")
            .order_by(UserModel.created_at.asc())
            .all()
        )

    def get_pending_count(self) -> int:
        return self.db.query(UserModel).filter(UserModel.status == "PENDING").count()

    def approve_user(
        self,
        user_id: int,
        assigned_role: str,
        admin_username: str,
        granted_permissions: Optional[List[str]] = None,
        revoked_permissions: Optional[List[str]] = None,
        ip_address: str = "127.0.0.1",
    ) -> UserModel:
        user = self.db.query(UserModel).filter(UserModel.id == user_id).first()
        if not user:
            raise ValueError("Target user not found.")

        user.status = "APPROVED"
        user.role_name = assigned_role.lower()
        user.rejection_reason = None
        user.session_version += 1

        # Apply any custom permission overrides
        if granted_permissions or revoked_permissions:
            self.db.query(UserOverrideModel).filter(UserOverrideModel.user_id == user.id).delete()
            for p in (granted_permissions or []):
                self.db.add(UserOverrideModel(user_id=user.id, permission_name=p.strip().lower(), is_granted=True))
            for p in (revoked_permissions or []):
                self.db.add(UserOverrideModel(user_id=user.id, permission_name=p.strip().lower(), is_granted=False))

        self.db.commit()
        self.db.refresh(user)

        self.audit.log(
            action="USER_APPROVED",
            username=admin_username,
            status="ALLOWED",
            user_id=user.id,
            resource_type="approval",
            resource_id=str(user.id),
            ip_address=ip_address,
            details=f"Admin '{admin_username}' approved user '{user.username}' with role '{assigned_role}'.",
        )
        return user

    def reject_user(
        self,
        user_id: int,
        reason: str,
        admin_username: str,
        ip_address: str = "127.0.0.1",
    ) -> UserModel:
        user = self.db.query(UserModel).filter(UserModel.id == user_id).first()
        if not user:
            raise ValueError("Target user not found.")

        user.status = "REJECTED"
        user.rejection_reason = reason.strip() if reason else "Declined by administrator."
        user.session_version += 1
        self.db.commit()
        self.db.refresh(user)

        self.audit.log(
            action="USER_REJECTED",
            username=admin_username,
            status="ALLOWED",
            user_id=user.id,
            resource_type="approval",
            resource_id=str(user.id),
            ip_address=ip_address,
            details=f"Admin rejected user '{user.username}'. Reason: {user.rejection_reason}",
        )
        return user

    def suspend_user(self, user_id: int, admin_username: str, ip_address: str = "127.0.0.1") -> UserModel:
        user = self.db.query(UserModel).filter(UserModel.id == user_id).first()
        if not user:
            raise ValueError("Target user not found.")

        user.status = "SUSPENDED"
        user.session_version += 1  # Invalidates current session tokens immediately
        self.db.commit()
        self.db.refresh(user)

        self.audit.log(
            action="USER_SUSPENDED",
            username=admin_username,
            status="ALLOWED",
            user_id=user.id,
            resource_type="user",
            resource_id=str(user.id),
            ip_address=ip_address,
            details=f"Admin suspended user '{user.username}'. Sessions invalidated.",
        )
        return user

    def reactivate_user(self, user_id: int, admin_username: str, ip_address: str = "127.0.0.1") -> UserModel:
        user = self.db.query(UserModel).filter(UserModel.id == user_id).first()
        if not user:
            raise ValueError("Target user not found.")

        user.status = "APPROVED"
        user.session_version += 1
        self.db.commit()
        self.db.refresh(user)

        self.audit.log(
            action="USER_REACTIVATED",
            username=admin_username,
            status="ALLOWED",
            user_id=user.id,
            resource_type="user",
            resource_id=str(user.id),
            ip_address=ip_address,
            details=f"Admin re-activated user '{user.username}'.",
        )
        return user

    def set_storage_quota(self, user_id: int, quota_mb: int, admin_username: str, ip_address: str = "127.0.0.1") -> UserModel:
        user = self.db.query(UserModel).filter(UserModel.id == user_id).first()
        if not user:
            raise ValueError("Target user not found.")

        user.storage_quota_bytes = quota_mb * 1024 * 1024
        self.db.commit()
        self.db.refresh(user)

        self.audit.log(
            action="QUOTA_MODIFIED",
            username=admin_username,
            status="ALLOWED",
            user_id=user.id,
            resource_type="user",
            resource_id=str(user.id),
            ip_address=ip_address,
            details=f"Storage quota for '{user.username}' set to {quota_mb} MB.",
        )
        return user

    def change_password(
        self,
        user_id: int,
        current_password: str,
        new_password: str,
        confirm_password: str,
        ip_address: str = "127.0.0.1",
    ) -> UserModel:
        user = self.db.query(UserModel).filter(UserModel.id == user_id).first()
        if not user:
            raise ValueError("User not found.")

        if not self.verify_password(current_password, user.password_hash):
            self.audit.log(
                action="PASSWORD_CHANGE_FAILED",
                username=user.username,
                status="DENIED",
                user_id=user.id,
                resource_type="auth",
                ip_address=ip_address,
                details="Incorrect current password provided.",
            )
            raise ValueError("Current password is incorrect.")

        if new_password != confirm_password:
            raise ValueError("New password and confirmation do not match.")

        valid, err = self.validate_password_strength(new_password)
        if not valid:
            raise ValueError(err)

        user.password_hash = self.hash_password(new_password)
        user.session_version += 1  # Invalidate other active sessions
        self.db.commit()
        self.db.refresh(user)

        self.audit.log(
            action="PASSWORD_CHANGED",
            username=user.username,
            status="ALLOWED",
            user_id=user.id,
            resource_type="auth",
            ip_address=ip_address,
            details="User successfully changed password. Sessions refreshed.",
        )
        return user

    def admin_reset_password(
        self,
        target_user_id: int,
        new_password: str,
        admin_username: str,
        ip_address: str = "127.0.0.1",
    ) -> UserModel:
        user = self.db.query(UserModel).filter(UserModel.id == target_user_id).first()
        if not user:
            raise ValueError("Target user not found.")

        valid, err = self.validate_password_strength(new_password)
        if not valid:
            raise ValueError(err)

        user.password_hash = self.hash_password(new_password)
        user.session_version += 1  # Invalidate all existing sessions
        self.db.commit()
        self.db.refresh(user)

        self.audit.log(
            action="ADMIN_PASSWORD_RESET",
            username=admin_username,
            status="ALLOWED",
            user_id=user.id,
            resource_type="auth",
            resource_id=str(user.id),
            ip_address=ip_address,
            details=f"Admin '{admin_username}' reset password for '{user.username}'. Sessions revoked.",
        )
        return user

