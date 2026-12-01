"""
Core interfaces for VaultShare adhering to OOP and Interface Segregation principles.
Independent of any web framework or database layer.
"""
from abc import ABC, abstractmethod
from typing import Any, Optional


class IReadable(ABC):
    """Interface for entities capable of viewing and downloading files."""

    @abstractmethod
    def can_view(self, file: Any) -> bool:
        """Determine whether the user has permission to view file details."""
        pass

    @abstractmethod
    def can_download(self, file: Any) -> bool:
        """Determine whether the user has permission to download/decrypt file content."""
        pass


class IWritable(ABC):
    """Interface for entities capable of modifying file storage (upload, edit, delete)."""

    @abstractmethod
    def can_upload(self) -> bool:
        """Determine whether the user has permission to upload new files."""
        pass

    @abstractmethod
    def can_edit(self, file: Any) -> bool:
        """Determine whether the user has permission to edit or replace file content."""
        pass

    @abstractmethod
    def can_delete(self, file: Any) -> bool:
        """Determine whether the user has permission to delete the file."""
        pass


class IShareable(ABC):
    """Interface for entities capable of sharing files with other users."""

    @abstractmethod
    def can_share(self, file: Any, target_user: Optional[Any] = None) -> bool:
        """Determine whether the user has permission to share the file with another user."""
        pass


class ICryptoOperable(ABC):
    """Interface for entities capable of explicit cryptographic operations (encrypting/decrypting files)."""

    @abstractmethod
    def can_encrypt(self, file: Any = None) -> bool:
        """Determine whether the user can trigger encryption on a file."""
        pass

    @abstractmethod
    def can_decrypt(self, file: Any = None) -> bool:
        """Determine whether the user can trigger explicit decryption/preview on a file."""
        pass


class IAdministrable(ABC):
    """Interface for administrative operations."""

    @abstractmethod
    def can_approve_users(self) -> bool:
        """Determine whether the user has permission to approve or reject pending registrations."""
        pass

    @abstractmethod
    def can_manage_users(self) -> bool:
        """Determine whether the user has permission to list, suspend, or reactivate users."""
        pass

    @abstractmethod
    def can_assign_roles(self) -> bool:
        """Determine whether the user has permission to change or assign roles."""
        pass

    @abstractmethod
    def can_grant_permissions(self) -> bool:
        """Determine whether the user has permission to grant or revoke custom user overrides."""
        pass

    @abstractmethod
    def can_view_audit_log(self) -> bool:
        """Determine whether the user has permission to inspect the security audit trail."""
        pass


class IEncryptionService(ABC):
    """Interface for cryptographic services supporting encryption at rest."""

    @abstractmethod
    def encrypt(self, data: bytes) -> bytes:
        """Encrypt raw bytes into ciphertext."""
        pass

    @abstractmethod
    def decrypt(self, token: bytes) -> bytes:
        """Decrypt ciphertext back into original raw bytes."""
        pass
