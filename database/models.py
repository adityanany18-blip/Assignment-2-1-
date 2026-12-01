"""
SQLAlchemy ORM models for VaultShare.
Enforces relational integrity, approval states, storage quotas, and permission overrides.
"""
import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship
from database.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class UserModel(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    username = Column(String(64), unique=True, index=True, nullable=False)
    email = Column(String(120), unique=True, index=True, nullable=False)
    password_hash = Column(String(256), nullable=False)
    role_name = Column(String(32), nullable=False, default="viewer")
    # Admin approval states: PENDING, APPROVED, REJECTED, SUSPENDED
    status = Column(String(32), nullable=False, default="PENDING", index=True)
    rejection_reason = Column(Text, nullable=True)
    storage_quota_bytes = Column(Integer, nullable=False, default=50 * 1024 * 1024)  # 50 MB
    has_seen_welcome = Column(Boolean, nullable=False, default=False)
    session_version = Column(Integer, nullable=False, default=1)
    created_at = Column(DateTime, default=utcnow, nullable=False)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    files = relationship("FileModel", back_populates="owner", cascade="all, delete-orphan")
    shares = relationship("FileShareModel", back_populates="user", foreign_keys="[FileShareModel.shared_with_user_id]")
    overrides = relationship("UserOverrideModel", back_populates="user", cascade="all, delete-orphan")

    @property
    def is_active(self) -> bool:
        return self.status == "APPROVED"


class UserOverrideModel(Base):
    __tablename__ = "user_overrides"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    permission_name = Column(String(64), nullable=False)
    is_granted = Column(Boolean, nullable=False, default=True)  # True = granted, False = revoked
    created_at = Column(DateTime, default=utcnow, nullable=False)

    user = relationship("UserModel", back_populates="overrides")


class FileModel(Base):
    __tablename__ = "files"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    original_filename = Column(String(255), nullable=False)
    stored_filename = Column(String(255), nullable=False, unique=True)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    size_bytes = Column(Integer, nullable=False)
    mime_type = Column(String(128), nullable=False, default="application/octet-stream")
    checksum_sha256 = Column(String(64), nullable=False)
    is_encrypted = Column(Boolean, default=True, nullable=False)
    is_public = Column(Boolean, default=False, nullable=False)
    is_starred = Column(Boolean, default=False, nullable=False)
    encryption_mode = Column(String(32), default="SYSTEM_KEY", nullable=False)  # "SYSTEM_KEY" or "CUSTOM_KEY"
    custom_salt = Column(String(64), nullable=True)
    key_hint = Column(String(128), nullable=True)
    last_crypto_operation = Column(String(64), default="AES-256 (Uploaded)", nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    owner = relationship("UserModel", back_populates="files")
    shares = relationship("FileShareModel", back_populates="file", cascade="all, delete-orphan")


class FileShareModel(Base):
    __tablename__ = "file_shares"

    id = Column(Integer, primary_key=True, autoincrement=True)
    file_id = Column(String(36), ForeignKey("files.id", ondelete="CASCADE"), nullable=False, index=True)
    shared_with_user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    permission = Column(String(20), nullable=False, default="view")  # 'view' or 'edit'
    created_at = Column(DateTime, default=utcnow, nullable=False)

    file = relationship("FileModel", back_populates="shares")
    user = relationship("UserModel", back_populates="shares")


class AuditLogModel(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    timestamp = Column(DateTime, default=utcnow, nullable=False, index=True)
    user_id = Column(Integer, nullable=True, index=True)
    username = Column(String(64), nullable=False, index=True)
    action = Column(String(64), nullable=False, index=True)
    resource_type = Column(String(32), nullable=True)  # 'file', 'user', 'auth', 'system', 'approval'
    resource_id = Column(String(64), nullable=True)
    ip_address = Column(String(45), nullable=True)
    status = Column(String(16), nullable=False, index=True)  # 'ALLOWED' or 'DENIED'
    details = Column(Text, nullable=True)
