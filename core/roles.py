"""
OOP Role Hierarchy for VaultShare.
Defines User base class, PermissionOverride layer, and polymorphic Viewer, Editor, and Admin subclasses
conforming to IReadable, IWritable, IShareable, ICryptoOperable, and IAdministrable interfaces.
"""
from abc import ABC, abstractmethod
from typing import Any, List, Optional, Set
from core.interfaces import (
    IReadable,
    IWritable,
    IShareable,
    ICryptoOperable,
    IAdministrable,
)


class PermissionOverride:
    """
    Admin-controlled granular permission override layered on top of role defaults.
    Permits an Administrator to explicitly grant or revoke specific capabilities
    for an individual user without altering their base role class.
    """

    def __init__(
        self,
        user_id: int = 0,
        granted: Optional[Set[str]] = None,
        revoked: Optional[Set[str]] = None,
    ):
        self.user_id = user_id
        self.granted: Set[str] = {p.strip().lower() for p in (granted or set())}
        self.revoked: Set[str] = {p.strip().lower() for p in (revoked or set())}

    def check_override(self, action: str) -> Optional[bool]:
        """
        Check if an action is explicitly overridden.
        Returns:
            False: if explicitly revoked (takes precedence)
            True: if explicitly granted
            None: if no override exists (fall back to role hierarchy)
        """
        norm_action = action.strip().lower()
        if norm_action in self.revoked:
            return False
        if norm_action in self.granted:
            return True
        return None

    def grant(self, action: str) -> None:
        norm = action.strip().lower()
        self.revoked.discard(norm)
        self.granted.add(norm)

    def revoke(self, action: str) -> None:
        norm = action.strip().lower()
        self.granted.discard(norm)
        self.revoked.add(norm)

    def clear(self, action: str) -> None:
        norm = action.strip().lower()
        self.granted.discard(norm)
        self.revoked.discard(norm)


class User(ABC):
    """
    Abstract base class representing an authenticated user identity in the domain.
    Enforces polymorphic permission queries without role-name if/else conditionals.
    """

    VALID_STATUSES = {"PENDING", "APPROVED", "REJECTED", "SUSPENDED"}

    def __init__(
        self,
        id: int,
        username: str,
        email: str,
        password_hash: str,
        role_name: str,
        status: str = "APPROVED",
        permission_override: Optional[PermissionOverride] = None,
    ):
        self.id = id
        self.username = username
        self.email = email
        self.password_hash = password_hash
        self.role_name = role_name
        self.status = (status or "PENDING").upper()
        self.permission_override = permission_override

    @property
    def is_active(self) -> bool:
        """User is only active if their status is APPROVED."""
        return self.status == "APPROVED"

    @is_active.setter
    def is_active(self, value: bool) -> None:
        self.status = "APPROVED" if value else "SUSPENDED"

    @abstractmethod
    def get_permissions(self) -> List[str]:
        """Return the comprehensive list of actions this role is capable of."""
        pass

    def has_permission(
        self,
        action: str,
        resource: Optional[Any] = None,
        target_user: Optional[Any] = None,
    ) -> bool:
        """
        Polymorphically evaluate whether this user can perform an action.
        Evaluates approval status -> Admin overrides -> polymorphic role dispatch.
        """
        # Security Boundary: Only APPROVED users can perform actions
        if self.status != "APPROVED":
            return False

        action_norm = action.strip().lower()

        # Check Admin-controlled permission overrides first
        if self.permission_override:
            override_result = self.permission_override.check_override(action_norm)
            if override_result is not None:
                # If resource is given and action is resource-specific, apply resource check if granted
                if override_result is True:
                    return self._handle_granted_action(action_norm, resource, target_user)
                return False

        return self._dispatch_permission(action_norm, resource, target_user)

    def _handle_granted_action(
        self,
        action: str,
        resource: Optional[Any] = None,
        target_user: Optional[Any] = None,
    ) -> bool:
        """Handle actions when an override explicitly grants permission."""
        # Generic capability is granted
        if resource is None:
            return True
        # If granted write/edit/delete on a file, allow operation
        return True

    @abstractmethod
    def _dispatch_permission(
        self,
        action: str,
        resource: Optional[Any] = None,
        target_user: Optional[Any] = None,
    ) -> bool:
        """Concrete polymorphic dispatch implemented by subclasses."""
        pass

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} id={self.id} username='{self.username}' status='{self.status}'>"


class Viewer(User, IReadable):
    """
    Viewer role:
    - Implements IReadable (can_view, can_download).
    - Can only view/download files they own, public files, or files explicitly shared with them.
    - Cannot upload, edit, delete, share, encrypt/decrypt, or perform administrative tasks.
    """

    def _file_accessible(self, file: Any, required_perm: str = "view") -> bool:
        if file is None:
            return True
        if getattr(file, "owner_id", None) == self.id:
            return True
        if getattr(file, "is_public", False):
            return True
        shares = getattr(file, "shares", None)
        if shares is not None:
            for share in shares:
                share_user_id = getattr(share, "shared_with_user_id", None)
                share_perm = getattr(share, "permission", "view")
                if share_user_id == self.id:
                    if required_perm == "view":
                        return True
                    if required_perm == "edit" and share_perm == "edit":
                        return True
        return False

    def can_view(self, file: Any) -> bool:
        return self._file_accessible(file, required_perm="view")

    def can_download(self, file: Any) -> bool:
        return self._file_accessible(file, required_perm="view")

    def get_permissions(self) -> List[str]:
        base = ["view", "download"]
        if self.permission_override:
            for g in self.permission_override.granted:
                if g not in base:
                    base.append(g)
            base = [p for p in base if p not in self.permission_override.revoked]
        return base

    def _dispatch_permission(
        self,
        action: str,
        resource: Optional[Any] = None,
        target_user: Optional[Any] = None,
    ) -> bool:
        readable_handlers = {
            "view": lambda: self.can_view(resource),
            "download": lambda: self.can_download(resource),
        }
        handler = readable_handlers.get(action)
        if handler:
            return handler()
        return False


class Editor(Viewer, IWritable, IShareable, ICryptoOperable):
    """
    Editor role:
    - Inherits from Viewer (implements IReadable).
    - Implements IWritable (can_upload, can_edit, can_delete).
    - Implements IShareable (can_share).
    - Implements ICryptoOperable (can_encrypt, can_decrypt).
    - Can upload new files.
    - Can edit/replace own files, or files shared with 'edit' permission.
    - Can delete and share only their own files.
    - Can perform explicit crypto operations on accessible files.
    - No administrative capabilities.
    """

    def can_upload(self) -> bool:
        return self.is_active

    def can_edit(self, file: Any) -> bool:
        if file is None:
            return True
        if getattr(file, "owner_id", None) == self.id:
            return True
        return self._file_accessible(file, required_perm="edit")

    def can_delete(self, file: Any) -> bool:
        if file is None:
            return True
        return getattr(file, "owner_id", None) == self.id

    def can_share(self, file: Any, target_user: Optional[Any] = None) -> bool:
        if file is None:
            return True
        return getattr(file, "owner_id", None) == self.id

    def can_encrypt(self, file: Any = None) -> bool:
        if file is None:
            return True
        return getattr(file, "owner_id", None) == self.id

    def can_decrypt(self, file: Any = None) -> bool:
        if file is None:
            return True
        return self._file_accessible(file, required_perm="view")

    def get_permissions(self) -> List[str]:
        base = super().get_permissions() + ["upload", "edit", "delete", "share", "encrypt", "decrypt"]
        if self.permission_override:
            for g in self.permission_override.granted:
                if g not in base:
                    base.append(g)
            base = [p for p in base if p not in self.permission_override.revoked]
        return list(dict.fromkeys(base))

    def _dispatch_permission(
        self,
        action: str,
        resource: Optional[Any] = None,
        target_user: Optional[Any] = None,
    ) -> bool:
        editor_handlers = {
            "upload": lambda: self.can_upload(),
            "edit": lambda: self.can_edit(resource),
            "delete": lambda: self.can_delete(resource),
            "share": lambda: self.can_share(resource, target_user),
            "encrypt": lambda: self.can_encrypt(resource),
            "decrypt": lambda: self.can_decrypt(resource),
        }
        handler = editor_handlers.get(action)
        if handler:
            return handler()
        return super()._dispatch_permission(action, resource, target_user)


class Admin(Editor, IAdministrable):
    """
    Admin role:
    - Inherits from Editor (and Viewer).
    - Implements IAdministrable (can_approve_users, can_manage_users, can_assign_roles,
      can_grant_permissions, can_view_audit_log).
    - Full universal access to all files, encryption pipelines, and public links.
    """

    # Admin overrides all file operations
    def can_view(self, file: Any) -> bool:
        return True

    def can_download(self, file: Any) -> bool:
        return True

    def can_edit(self, file: Any) -> bool:
        return True

    def can_delete(self, file: Any) -> bool:
        return True

    def can_share(self, file: Any, target_user: Optional[Any] = None) -> bool:
        return True

    def can_encrypt(self, file: Any = None) -> bool:
        return True

    def can_decrypt(self, file: Any = None) -> bool:
        return True

    # IAdministrable implementation
    def can_approve_users(self) -> bool:
        return self.is_active

    def can_manage_users(self) -> bool:
        return self.is_active

    def can_assign_roles(self) -> bool:
        return self.is_active

    def can_grant_permissions(self) -> bool:
        return self.is_active

    def can_view_audit_log(self) -> bool:
        return self.is_active

    def get_permissions(self) -> List[str]:
        base = super().get_permissions() + [
            "approve_users",
            "manage_users",
            "assign_roles",
            "grant_permissions",
            "view_audit_log",
            "deploy_public_link",
        ]
        return list(dict.fromkeys(base))

    def _dispatch_permission(
        self,
        action: str,
        resource: Optional[Any] = None,
        target_user: Optional[Any] = None,
    ) -> bool:
        admin_handlers = {
            "approve_users": lambda: self.can_approve_users(),
            "manage_users": lambda: self.can_manage_users(),
            "assign_roles": lambda: self.can_assign_roles(),
            "grant_permissions": lambda: self.can_grant_permissions(),
            "view_audit_log": lambda: self.can_view_audit_log(),
            "deploy_public_link": lambda: self.is_active,
        }
        handler = admin_handlers.get(action)
        if handler:
            return handler()
        return super()._dispatch_permission(action, resource, target_user)
