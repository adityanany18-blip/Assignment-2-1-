"""
File Service for VaultShare.
Encapsulates secure file storage, Fernet encryption at rest, integrity hashing,
user storage quotas, and explicit Encryption Center operations.
"""
import os
import re
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy.orm import Session, joinedload
from core.interfaces import IEncryptionService
from core.encryption import (
    FernetEncryptionService,
    compute_sha256,
    resolve_encryption_key,
    generate_salt,
)
from core.roles import User
from database.models import FileModel, FileShareModel, UserModel, AuditLogModel
from services.audit_service import AuditService

DEFAULT_STORAGE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "storage", "encrypted_vault"
)
MAX_FILE_SIZE_BYTES = 25 * 1024 * 1024  # 25 MB

DISALLOWED_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".sh", ".bash", ".vbs", ".ps1", ".psm1",
    ".dll", ".so", ".com", ".scr", ".msi", ".jar", ".reg", ".pif",
    ".hta", ".cpl", ".vbe", ".wsf", ".wsh",
}


def sanitize_filename(filename: str) -> str:
    if not filename:
        return "unnamed_file.dat"
    cleaned = os.path.basename(filename)
    cleaned = re.sub(r"[\x00-\x1f\x7f-\x9f]", "", cleaned)
    cleaned = re.sub(r'["*/:<>?\\|]', "_", cleaned)
    cleaned = cleaned.strip(". ")
    if not cleaned:
        cleaned = "vault_file.dat"
    return cleaned[:200]


class FileService:
    """
    File operations service managing encrypted storage, storage quotas,
    polymorphic access control, and Encryption Center lifecycle actions.
    """

    def __init__(
        self,
        db: Session,
        encryption_service: Optional[IEncryptionService] = None,
        audit_service: Optional[AuditService] = None,
        storage_dir: Optional[str] = None,
    ):
        self.db = db
        self.encryption = encryption_service or FernetEncryptionService()
        self.audit = audit_service or AuditService(db)
        self.storage_dir = storage_dir or DEFAULT_STORAGE_DIR
        os.makedirs(self.storage_dir, exist_ok=True)

    def _get_file_path(self, stored_filename: str) -> str:
        return os.path.join(self.storage_dir, stored_filename)

    def get_user_storage_used(self, user_id: int) -> int:
        files = self.db.query(FileModel).filter(FileModel.owner_id == user_id).all()
        return sum(f.size_bytes for f in files)

    def get_storage_stats(self, user: User) -> Dict[str, Any]:
        orm_user = self.db.query(UserModel).filter(UserModel.id == user.id).first()
        quota = orm_user.storage_quota_bytes if orm_user else (50 * 1024 * 1024)
        used = self.get_user_storage_used(user.id)
        pct = min(100.0, (used / quota * 100.0)) if quota > 0 else 0.0
        return {
            "used_bytes": used,
            "quota_bytes": quota,
            "used_mb": round(used / (1024 * 1024), 2),
            "quota_mb": round(quota / (1024 * 1024), 1),
            "percentage": round(pct, 1),
        }

    def validate_file(self, filename: str, file_size: int, user_id: Optional[int] = None) -> None:
        if file_size > MAX_FILE_SIZE_BYTES:
            raise ValueError(
                f"File size ({file_size / (1024*1024):.2f}MB) exceeds maximum allowed limit of {MAX_FILE_SIZE_BYTES / (1024*1024)}MB."
            )

        _, ext = os.path.splitext(filename)
        if ext.lower() in DISALLOWED_EXTENSIONS:
            raise ValueError(f"File extension '{ext}' is prohibited for security reasons.")

        # Quota check
        if user_id:
            orm_user = self.db.query(UserModel).filter(UserModel.id == user_id).first()
            if orm_user and orm_user.role_name != "admin":
                current_used = self.get_user_storage_used(user_id)
                if current_used + file_size > orm_user.storage_quota_bytes:
                    quota_mb = orm_user.storage_quota_bytes / (1024 * 1024)
                    raise ValueError(f"Storage quota exceeded! User quota is {quota_mb:.1f} MB.")

    def upload_file(
        self,
        user: User,
        file_bytes: bytes,
        original_filename: str,
        mime_type: str = "application/octet-stream",
        ip_address: str = "127.0.0.1",
        is_public: bool = False,
        custom_key: Optional[str] = None,
        key_hint: Optional[str] = None,
    ) -> FileModel:
        if not user.has_permission("upload"):
            self.audit.log(
                action="FILE_UPLOAD_DENIED",
                username=user.username,
                status="DENIED",
                user_id=user.id,
                resource_type="file",
                ip_address=ip_address,
                details=f"Role '{user.role_name}' attempted upload without IWritable capability.",
            )
            raise PermissionError("Access Denied: Your role does not have upload permissions.")

        clean_name = sanitize_filename(original_filename)
        file_size = len(file_bytes)
        self.validate_file(clean_name, file_size, user_id=user.id)

        checksum = compute_sha256(file_bytes)

        # Handle custom key vs system managed key
        encryption_mode = "SYSTEM_KEY"
        custom_salt_hex = None
        clean_hint = (key_hint or "").strip()[:128] if key_hint else None

        if custom_key and custom_key.strip():
            encryption_mode = "CUSTOM_KEY"
            salt_bytes = generate_salt(16)
            custom_salt_hex = salt_bytes.hex()
            derived_key = resolve_encryption_key(custom_key, salt_bytes)
            custom_crypto = FernetEncryptionService(key=derived_key)
            ciphertext = custom_crypto.encrypt(file_bytes)
            last_op = "Custom Key (AES-256)"
        else:
            ciphertext = self.encryption.encrypt(file_bytes)
            last_op = "AES-256 (Uploaded)"

        file_id = str(uuid.uuid4())
        stored_filename = f"{file_id}.vault"
        disk_path = self._get_file_path(stored_filename)

        with open(disk_path, "wb") as f:
            f.write(ciphertext)

        file_record = FileModel(
            id=file_id,
            original_filename=clean_name,
            stored_filename=stored_filename,
            owner_id=user.id,
            size_bytes=file_size,
            mime_type=mime_type or "application/octet-stream",
            checksum_sha256=checksum,
            is_encrypted=True,
            is_public=is_public,
            is_starred=False,
            encryption_mode=encryption_mode,
            custom_salt=custom_salt_hex,
            key_hint=clean_hint,
            last_crypto_operation=last_op,
        )
        self.db.add(file_record)
        self.db.commit()
        self.db.refresh(file_record)

        self.audit.log(
            action="FILE_UPLOAD",
            username=user.username,
            status="ALLOWED",
            user_id=user.id,
            resource_type="file",
            resource_id=file_record.id,
            ip_address=ip_address,
            details=f"Uploaded '{clean_name}' ({file_size} bytes). Mode: {encryption_mode} (SHA256: {checksum[:12]}...).",
        )
        return file_record

    def download_file(
        self,
        user: User,
        file_id: str,
        ip_address: str = "127.0.0.1",
        key: Optional[str] = None,
    ) -> Tuple[bytes, FileModel]:
        file_record = (
            self.db.query(FileModel)
            .options(joinedload(FileModel.shares), joinedload(FileModel.owner))
            .filter(FileModel.id == file_id)
            .first()
        )
        if not file_record:
            raise FileNotFoundError("The requested file does not exist.")

        if not user.has_permission("download", resource=file_record):
            self.audit.log(
                action="FILE_DOWNLOAD_DENIED",
                username=user.username,
                status="DENIED",
                user_id=user.id,
                resource_type="file",
                resource_id=file_record.id,
                ip_address=ip_address,
                details=f"Unauthorized download attempt by '{user.username}' on '{file_record.original_filename}'.",
            )
            raise PermissionError("Access Denied: You do not have permission to download this file.")

        disk_path = self._get_file_path(file_record.stored_filename)
        if not os.path.exists(disk_path):
            raise FileNotFoundError("Encrypted file payload missing from storage vault.")

        with open(disk_path, "rb") as f:
            stored_data = f.read()

        if file_record.is_encrypted:
            if file_record.encryption_mode == "CUSTOM_KEY":
                if not key or not key.strip():
                    raise ValueError("Decryption Key Required: This file is encrypted with a custom key.")
                salt_bytes = bytes.fromhex(file_record.custom_salt) if file_record.custom_salt else b"vaultshare_default_salt_2026"
                try:
                    derived_key = resolve_encryption_key(key, salt_bytes)
                    custom_crypto = FernetEncryptionService(key=derived_key)
                    plaintext = custom_crypto.decrypt(stored_data)
                except Exception as exc:
                    self.audit.log(
                        action="CUSTOM_KEY_DECRYPT_FAILED",
                        username=user.username,
                        status="DENIED",
                        user_id=user.id,
                        resource_type="file",
                        resource_id=file_record.id,
                        ip_address=ip_address,
                        details=f"Invalid custom decryption key for '{file_record.original_filename}'.",
                    )
                    raise ValueError("Decryption failed: Invalid encryption key or passphrase.") from exc
            else:
                plaintext = self.encryption.decrypt(stored_data)
        else:
            plaintext = stored_data

        calculated_checksum = compute_sha256(plaintext)
        if calculated_checksum != file_record.checksum_sha256:
            self.audit.log(
                action="INTEGRITY_VIOLATION",
                username=user.username,
                status="DENIED",
                user_id=user.id,
                resource_type="file",
                resource_id=file_record.id,
                ip_address=ip_address,
                details=f"Checksum mismatch on '{file_record.original_filename}'.",
            )
            raise ValueError("Integrity check failed: Decrypted file checksum does not match recorded SHA-256 digest.")

        self.audit.log(
            action="FILE_DOWNLOAD",
            username=user.username,
            status="ALLOWED",
            user_id=user.id,
            resource_type="file",
            resource_id=file_record.id,
            ip_address=ip_address,
            details=f"Downloaded and verified '{file_record.original_filename}'.",
        )
        return plaintext, file_record

    def preview_file(
        self,
        user: User,
        file_id: str,
        ip_address: str = "127.0.0.1",
        key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """In-memory decryption for preview with side-by-side ciphertext comparison."""
        plaintext_bytes, meta = self.download_file(user, file_id, ip_address=ip_address, key=key)
        is_text = False
        preview_text = ""
        try:
            preview_text = plaintext_bytes[:4000].decode("utf-8")
            is_text = True
        except UnicodeDecodeError:
            is_text = False
            preview_text = f"Binary content ({len(plaintext_bytes)} bytes). Preview available via Download."

        disk_path = self._get_file_path(meta.stored_filename)
        raw_ciphertext = b""
        if os.path.exists(disk_path):
            with open(disk_path, "rb") as f:
                raw_ciphertext = f.read()
        ciphertext_sample = raw_ciphertext[:1800].decode("latin-1", errors="replace")

        size_kb = round(meta.size_bytes / 1024, 1)
        size_str = f"{size_kb} KB" if meta.size_bytes < 1024 * 1024 else f"{round(meta.size_bytes / (1024 * 1024), 2)} MB"

        return {
            "id": meta.id,
            "filename": meta.original_filename,
            "size_bytes": meta.size_bytes,
            "size_formatted": size_str,
            "mime_type": meta.mime_type,
            "checksum": meta.checksum_sha256,
            "is_text": is_text,
            "preview_text": preview_text,
            "is_encrypted": meta.is_encrypted,
            "is_starred": getattr(meta, "is_starred", False),
            "encryption_mode": getattr(meta, "encryption_mode", "SYSTEM_KEY"),
            "key_hint": getattr(meta, "key_hint", None),
            "ciphertext_sample": ciphertext_sample,
            "stored_filename": meta.stored_filename,
            "is_public": meta.is_public,
            "public_url": f"/public/{meta.id}" if meta.is_public else None,
            "download_url": f"/files/{meta.id}/download",
            "owner": meta.owner.username if meta.owner else "Unknown",
        }

    def get_public_file(
        self,
        file_id: str,
        ip_address: str = "127.0.0.1",
        key: Optional[str] = None,
    ) -> Tuple[bytes, FileModel]:
        """Fetch and decrypt a file deployed under a public link (accessible without login)."""
        file_record = (
            self.db.query(FileModel)
            .options(joinedload(FileModel.owner))
            .filter(FileModel.id == file_id)
            .first()
        )
        if not file_record or not file_record.is_public:
            self.audit.log(
                action="PUBLIC_ACCESS_DENIED",
                username="anonymous",
                status="DENIED",
                resource_type="file",
                resource_id=file_id,
                ip_address=ip_address,
                details="Attempted access to file without public link authorization.",
            )
            raise PermissionError("Access Denied: This file has not been deployed with an active public link.")

        disk_path = self._get_file_path(file_record.stored_filename)
        if not os.path.exists(disk_path):
            raise FileNotFoundError("Encrypted file payload missing from storage vault.")

        with open(disk_path, "rb") as f:
            stored_data = f.read()

        if file_record.is_encrypted:
            if getattr(file_record, "encryption_mode", "SYSTEM_KEY") == "CUSTOM_KEY":
                if not key or not key.strip():
                    raise ValueError("Decryption Key Required: This public file requires a custom key to unlock.")
                salt_bytes = bytes.fromhex(file_record.custom_salt) if file_record.custom_salt else b"vaultshare_default_salt_2026"
                try:
                    derived_key = resolve_encryption_key(key, salt_bytes)
                    custom_crypto = FernetEncryptionService(key=derived_key)
                    plaintext = custom_crypto.decrypt(stored_data)
                except Exception as exc:
                    self.audit.log(
                        action="PUBLIC_CUSTOM_KEY_DECRYPT_FAILED",
                        username="anonymous",
                        status="DENIED",
                        resource_type="file",
                        resource_id=file_record.id,
                        ip_address=ip_address,
                        details="Invalid custom decryption key on public link.",
                    )
                    raise ValueError("Decryption failed: Invalid key or passphrase.") from exc
            else:
                plaintext = self.encryption.decrypt(stored_data)
        else:
            plaintext = stored_data

        calculated_checksum = compute_sha256(plaintext)
        if calculated_checksum != file_record.checksum_sha256:
            raise ValueError("Integrity check failed: Checksum does not match recorded digest.")

        self.audit.log(
            action="PUBLIC_FILE_DOWNLOAD",
            username="anonymous",
            status="ALLOWED",
            resource_type="file",
            resource_id=file_record.id,
            ip_address=ip_address,
            details=f"Anonymous download via public link: '{file_record.original_filename}'.",
        )
        return plaintext, file_record

    def public_preview(
        self,
        file_id: str,
        ip_address: str = "127.0.0.1",
        key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """In-memory decryption preview for publicly deployed files."""
        file_record = (
            self.db.query(FileModel)
            .options(joinedload(FileModel.owner))
            .filter(FileModel.id == file_id)
            .first()
        )
        if not file_record or not file_record.is_public:
            raise PermissionError("Access Denied: This file has not been deployed with an active public link.")

        disk_path = self._get_file_path(file_record.stored_filename)
        raw_ciphertext = b""
        if os.path.exists(disk_path):
            with open(disk_path, "rb") as f:
                raw_ciphertext = f.read()
        ciphertext_sample = raw_ciphertext[:1800].decode("latin-1", errors="replace")

        size_kb = round(file_record.size_bytes / 1024, 1)
        size_str = f"{size_kb} KB" if file_record.size_bytes < 1024 * 1024 else f"{round(file_record.size_bytes / (1024 * 1024), 2)} MB"

        is_custom_key = getattr(file_record, "encryption_mode", "SYSTEM_KEY") == "CUSTOM_KEY"
        if is_custom_key and not key:
            return {
                "id": file_record.id,
                "filename": file_record.original_filename,
                "size_bytes": file_record.size_bytes,
                "size_formatted": size_str,
                "mime_type": file_record.mime_type,
                "checksum": file_record.checksum_sha256,
                "is_text": True,
                "preview_text": "[Protected with Custom Encryption Key. Enter key below to decrypt in RAM.]",
                "is_encrypted": file_record.is_encrypted,
                "is_starred": getattr(file_record, "is_starred", False),
                "encryption_mode": "CUSTOM_KEY",
                "key_hint": getattr(file_record, "key_hint", None),
                "requires_key": True,
                "ciphertext_sample": ciphertext_sample,
                "stored_filename": file_record.stored_filename,
                "is_public": True,
                "public_url": f"/public/{file_record.id}",
                "download_url": f"/public/{file_record.id}/download",
                "owner": file_record.owner.username if file_record.owner else "Unknown",
            }

        plaintext_bytes, meta = self.get_public_file(file_id, ip_address=ip_address, key=key)
        is_text = False
        preview_text = ""
        try:
            preview_text = plaintext_bytes[:4000].decode("utf-8")
            is_text = True
        except UnicodeDecodeError:
            is_text = False
            preview_text = f"Binary content ({len(plaintext_bytes)} bytes). Preview available via Download."

        return {
            "id": meta.id,
            "filename": meta.original_filename,
            "size_bytes": meta.size_bytes,
            "size_formatted": size_str,
            "mime_type": meta.mime_type,
            "checksum": meta.checksum_sha256,
            "is_text": is_text,
            "preview_text": preview_text,
            "is_encrypted": meta.is_encrypted,
            "is_starred": getattr(meta, "is_starred", False),
            "encryption_mode": getattr(meta, "encryption_mode", "SYSTEM_KEY"),
            "key_hint": getattr(meta, "key_hint", None),
            "requires_key": False,
            "ciphertext_sample": ciphertext_sample,
            "stored_filename": meta.stored_filename,
            "is_public": True,
            "public_url": f"/public/{meta.id}",
            "download_url": f"/public/{meta.id}/download",
            "owner": meta.owner.username if meta.owner else "Unknown",
        }

    def revoke_public_link(self, user: User, file_id: str, ip_address: str = "127.0.0.1") -> FileModel:
        """Revoke a deployed public link, returning file to private restricted status."""
        file_record = self.db.query(FileModel).filter(FileModel.id == file_id).first()
        if not file_record:
            raise FileNotFoundError("The requested file does not exist.")

        if not user.has_permission("deploy_public_link", resource=file_record):
            raise PermissionError("Access Denied: Only Administrator can revoke public links.")

        file_record.is_public = False
        self.db.commit()
        self.db.refresh(file_record)

        self.audit.log(
            action="PUBLIC_LINK_REVOKED",
            username=user.username,
            status="ALLOWED",
            user_id=user.id,
            resource_type="file",
            resource_id=file_id,
            ip_address=ip_address,
            details=f"Admin revoked public link for '{file_record.original_filename}'.",
        )
        return file_record

    def encrypt_file_now(self, user: User, file_id: str, ip_address: str = "127.0.0.1") -> FileModel:
        """Explicitly re-encrypt or encrypt a file in the Encryption Center."""
        file_record = self.db.query(FileModel).filter(FileModel.id == file_id).first()
        if not file_record:
            raise FileNotFoundError("File not found.")

        if not user.has_permission("encrypt", resource=file_record):
            raise PermissionError("Access Denied: You do not have permission to encrypt this file.")

        # Read, ensure it's encrypted
        disk_path = self._get_file_path(file_record.stored_filename)
        with open(disk_path, "rb") as f:
            data = f.read()

        # If already encrypted, decrypt then re-encrypt with current active key
        if file_record.is_encrypted:
            plain = self.encryption.decrypt(data)
        else:
            plain = data

        new_ciphertext = self.encryption.encrypt(plain)
        with open(disk_path, "wb") as f:
            f.write(new_ciphertext)

        file_record.is_encrypted = True
        file_record.last_crypto_operation = f"AES-256 (Encrypted {datetime.now(timezone.utc).strftime('%H:%M:%S')})"
        self.db.commit()
        self.db.refresh(file_record)

        self.audit.log(
            action="FILE_ENCRYPT_MANUAL",
            username=user.username,
            status="ALLOWED",
            user_id=user.id,
            resource_type="file",
            resource_id=file_id,
            ip_address=ip_address,
            details=f"Manually executed AES-256 encryption on '{file_record.original_filename}'.",
        )
        return file_record

    def edit_file(
        self,
        user: User,
        file_id: str,
        new_bytes: bytes,
        new_filename: Optional[str] = None,
        ip_address: str = "127.0.0.1",
    ) -> FileModel:
        file_record = (
            self.db.query(FileModel)
            .options(joinedload(FileModel.shares))
            .filter(FileModel.id == file_id)
            .first()
        )
        if not file_record:
            raise FileNotFoundError("The requested file does not exist.")

        if not user.has_permission("edit", resource=file_record):
            self.audit.log(
                action="FILE_EDIT_DENIED",
                username=user.username,
                status="DENIED",
                user_id=user.id,
                resource_type="file",
                resource_id=file_record.id,
                ip_address=ip_address,
                details=f"Unauthorized edit attempt on '{file_record.original_filename}'.",
            )
            raise PermissionError("Access Denied: You do not have permission to edit or replace this file.")

        clean_name = sanitize_filename(new_filename) if new_filename else file_record.original_filename
        self.validate_file(clean_name, len(new_bytes))

        new_checksum = compute_sha256(new_bytes)
        new_ciphertext = self.encryption.encrypt(new_bytes)

        disk_path = self._get_file_path(file_record.stored_filename)
        with open(disk_path, "wb") as f:
            f.write(new_ciphertext)

        file_record.original_filename = clean_name
        file_record.size_bytes = len(new_bytes)
        file_record.checksum_sha256 = new_checksum
        file_record.last_crypto_operation = "AES-256 (Replaced Content)"

        self.db.commit()
        self.db.refresh(file_record)

        self.audit.log(
            action="FILE_EDIT",
            username=user.username,
            status="ALLOWED",
            user_id=user.id,
            resource_type="file",
            resource_id=file_record.id,
            ip_address=ip_address,
            details=f"Replaced content for '{clean_name}'.",
        )
        return file_record

    def delete_file(self, user: User, file_id: str, ip_address: str = "127.0.0.1") -> bool:
        file_record = (
            self.db.query(FileModel)
            .options(joinedload(FileModel.shares))
            .filter(FileModel.id == file_id)
            .first()
        )
        if not file_record:
            raise FileNotFoundError("The requested file does not exist.")

        if not user.has_permission("delete", resource=file_record):
            self.audit.log(
                action="FILE_DELETE_DENIED",
                username=user.username,
                status="DENIED",
                user_id=user.id,
                resource_type="file",
                resource_id=file_record.id,
                ip_address=ip_address,
                details=f"Unauthorized delete attempt by '{user.username}' on '{file_record.original_filename}'.",
            )
            raise PermissionError("Access Denied: You do not have permission to delete this file.")

        disk_path = self._get_file_path(file_record.stored_filename)
        if os.path.exists(disk_path):
            try:
                os.remove(disk_path)
            except OSError:
                pass

        filename = file_record.original_filename
        self.db.delete(file_record)
        self.db.commit()

        self.audit.log(
            action="FILE_DELETE",
            username=user.username,
            status="ALLOWED",
            user_id=user.id,
            resource_type="file",
            resource_id=file_id,
            ip_address=ip_address,
            details=f"Permanently purged encrypted file '{filename}'.",
        )
        return True

    def share_file(
        self,
        user: User,
        file_id: str,
        target_username: str,
        permission: str = "view",
        ip_address: str = "127.0.0.1",
    ) -> FileShareModel:
        file_record = (
            self.db.query(FileModel)
            .options(joinedload(FileModel.shares))
            .filter(FileModel.id == file_id)
            .first()
        )
        if not file_record:
            raise FileNotFoundError("The requested file does not exist.")

        target_user = self.db.query(UserModel).filter(UserModel.username == target_username.strip()).first()
        if not target_user:
            raise ValueError(f"User '{target_username}' not found.")

        if target_user.id == file_record.owner_id:
            raise ValueError("Cannot share file with its own owner.")

        if not user.has_permission("share", resource=file_record, target_user=target_user):
            self.audit.log(
                action="FILE_SHARE_DENIED",
                username=user.username,
                status="DENIED",
                user_id=user.id,
                resource_type="file",
                resource_id=file_record.id,
                ip_address=ip_address,
                details=f"Unauthorized share attempt on '{file_record.original_filename}'.",
            )
            raise PermissionError("Access Denied: You do not have permission to share this file.")

        perm_norm = "edit" if permission.lower() == "edit" else "view"
        existing_share = (
            self.db.query(FileShareModel)
            .filter(
                FileShareModel.file_id == file_id,
                FileShareModel.shared_with_user_id == target_user.id,
            )
            .first()
        )

        if existing_share:
            existing_share.permission = perm_norm
            share_record = existing_share
        else:
            share_record = FileShareModel(
                file_id=file_id,
                shared_with_user_id=target_user.id,
                permission=perm_norm,
            )
            self.db.add(share_record)

        self.db.commit()
        self.db.refresh(share_record)

        self.audit.log(
            action="FILE_SHARE",
            username=user.username,
            status="ALLOWED",
            user_id=user.id,
            resource_type="file",
            resource_id=file_id,
            ip_address=ip_address,
            details=f"Shared '{file_record.original_filename}' with '{target_user.username}' ({perm_norm.upper()}).",
        )
        return share_record

    def toggle_star_file(self, user: User, file_id: str, ip_address: str = "127.0.0.1") -> FileModel:
        file_record = self.db.query(FileModel).filter(FileModel.id == file_id).first()
        if not file_record:
            raise FileNotFoundError("Target file not found.")

        # Admin can star any file; others can star files they have view access to
        if not user.has_permission("view", resource=file_record):
            raise PermissionError("Access Denied: You cannot star an inaccessible file.")

        file_record.is_starred = not getattr(file_record, "is_starred", False)
        self.db.commit()
        self.db.refresh(file_record)

        action_label = "FILE_STARRED" if file_record.is_starred else "FILE_UNSTARRED"
        self.audit.log(
            action=action_label,
            username=user.username,
            status="ALLOWED",
            user_id=user.id,
            resource_type="file",
            resource_id=file_record.id,
            ip_address=ip_address,
            details=f"User '{user.username}' toggled star on '{file_record.original_filename}' (starred={file_record.is_starred}).",
        )
        return file_record

    def list_accessible_files(self, user: User) -> List[FileModel]:
        query = (
            self.db.query(FileModel)
            .options(joinedload(FileModel.owner), joinedload(FileModel.shares).joinedload(FileShareModel.user))
            .order_by(FileModel.is_starred.desc(), FileModel.created_at.desc())
        )
        if user.role_name == "admin":
            return query.all()

        all_files = query.all()
        return [f for f in all_files if user.has_permission("view", resource=f)]

    # --- Chart.js Data Analytics ---

    def get_analytics(self, user: User) -> Dict[str, Any]:
        """Aggregate data metrics for Chart.js interactive charts."""
        accessible_files = self.list_accessible_files(user)

        # 1. Files by Type
        type_counts: Dict[str, int] = defaultdict(int)
        for f in accessible_files:
            _, ext = os.path.splitext(f.original_filename)
            category = ext.lower().replace(".", "") or "other"
            if category in ["pdf"]:
                type_counts["PDF Documents"] += 1
            elif category in ["doc", "docx"]:
                type_counts["Word Documents"] += 1
            elif category in ["xls", "xlsx", "csv"]:
                type_counts["Spreadsheets"] += 1
            elif category in ["md", "txt"]:
                type_counts["Markdown / Text"] += 1
            else:
                type_counts["Other"] += 1

        if not type_counts:
            type_counts["No Files"] = 1

        # 2. Uploads Over Time
        date_counts: Dict[str, int] = defaultdict(int)
        for f in accessible_files:
            d_str = f.created_at.strftime("%b %d")
            date_counts[d_str] += 1

        dates_sorted = sorted(date_counts.keys())
        counts_sorted = [date_counts[d] for d in dates_sorted]
        if not dates_sorted:
            dates_sorted = ["Today"]
            counts_sorted = [0]

        # 3. User Activity
        user_counts: Dict[str, int] = defaultdict(int)
        for f in accessible_files:
            owner_name = f.owner.username if f.owner else "Unknown"
            user_counts[owner_name] += 1

        # 4. Security Actions (Allowed vs Denied) - Admin Only
        allowed_count = self.db.query(AuditLogModel).filter(AuditLogModel.status == "ALLOWED").count()
        denied_count = self.db.query(AuditLogModel).filter(AuditLogModel.status == "DENIED").count()

        return {
            "type_labels": list(type_counts.keys()),
            "type_data": list(type_counts.values()),
            "timeline_labels": dates_sorted,
            "timeline_data": counts_sorted,
            "user_labels": list(user_counts.keys()),
            "user_data": list(user_counts.values()),
            "security_labels": ["Allowed Operations", "Denied (Policy Triggers)"],
            "security_data": [allowed_count, denied_count],
        }
