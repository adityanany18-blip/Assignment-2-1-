"""
UserFactory and PermissionFactory for dynamic instantiation and role matrix computation.
"""
from typing import Any, Dict, List, Optional, Set, Type
from core.roles import User, Viewer, Editor, Admin, PermissionOverride


class UserFactory:
    """
    Factory creating concrete User subclass instances (Viewer, Editor, Admin)
    based on the persisted role name, approval status, and permission overrides.
    """

    _registry: Dict[str, Type[User]] = {
        "viewer": Viewer,
        "editor": Editor,
        "admin": Admin,
    }

    @classmethod
    def register_role(cls, role_name: str, user_subclass: Type[User]) -> None:
        """Allow runtime extension of the role hierarchy (Open-Closed Principle)."""
        cls._registry[role_name.strip().lower()] = user_subclass

    @classmethod
    def create_user(
        cls,
        id: int,
        username: str,
        email: str,
        password_hash: str,
        role_name: str,
        status: str = "APPROVED",
        permission_override: Optional[PermissionOverride] = None,
        overrides: Optional[PermissionOverride] = None,
    ) -> User:
        """Create the appropriate polymorphic User instance."""
        norm_role = (role_name or "").strip().lower()
        subclass = cls._registry.get(norm_role)
        if not subclass:
            raise ValueError(
                f"Unsupported role '{role_name}'. Supported roles: {list(cls._registry.keys())}"
            )

        actual_override = permission_override or overrides
        return subclass(
            id=id,
            username=username,
            email=email,
            password_hash=password_hash,
            role_name=norm_role,
            status=status,
            permission_override=actual_override,
        )

    @classmethod
    def from_orm(cls, orm_user: Any) -> User:
        """Convert a SQLAlchemy UserModel instance to a domain User subclass."""
        override = None
        if hasattr(orm_user, "overrides") and orm_user.overrides:
            granted: Set[str] = set()
            revoked: Set[str] = set()
            for ov in orm_user.overrides:
                if getattr(ov, "is_granted", True):
                    granted.add(ov.permission_name)
                else:
                    revoked.add(ov.permission_name)
            override = PermissionOverride(user_id=orm_user.id, granted=granted, revoked=revoked)

        return cls.create_user(
            id=orm_user.id,
            username=orm_user.username,
            email=orm_user.email,
            password_hash=orm_user.password_hash,
            role_name=orm_user.role_name,
            status=getattr(orm_user, "status", "APPROVED"),
            permission_override=override,
        )


class PermissionFactory:
    """
    Factory providing role capability introspection and permission matrices for UI & auditing.
    """

    ALL_ACTIONS = [
        "view",
        "download",
        "upload",
        "edit",
        "delete",
        "share",
        "encrypt",
        "decrypt",
        "approve_users",
        "manage_users",
        "assign_roles",
        "grant_permissions",
        "view_audit_log",
        "deploy_public_link",
    ]

    @classmethod
    def get_role_permissions(cls, role_name: str) -> List[str]:
        dummy = UserFactory.create_user(
            id=0,
            username="proto",
            email="proto@vaultshare.local",
            password_hash="x",
            role_name=role_name,
            status="APPROVED",
        )
        return dummy.get_permissions()

    @classmethod
    def get_permission_matrix(cls) -> Dict[str, Any]:
        """
        Build a comprehensive permissions matrix across Viewer, Editor, Admin.
        Used for the interactive Permissions Matrix page.
        """
        roles = ["viewer", "editor", "admin"]

        capabilities = [
            {
                "id": "view",
                "label": "View Files",
                "description": "View metadata & file listing",
                "category": "Read",
                "viewer": "Accessible / Shared",
                "editor": "Own + Shared",
                "admin": "All Files",
                "viewer_allowed": True,
                "editor_allowed": True,
                "admin_allowed": True,
                "interface": "IReadable.can_view()",
            },
            {
                "id": "download",
                "label": "Download & Decrypt",
                "description": "Decrypt AES-256 ciphertext in memory and download",
                "category": "Read",
                "viewer": "Accessible / Shared",
                "editor": "Own + Shared",
                "admin": "All Files",
                "viewer_allowed": True,
                "editor_allowed": True,
                "admin_allowed": True,
                "interface": "IReadable.can_download()",
            },
            {
                "id": "upload",
                "label": "Upload & Encrypt",
                "description": "Upload new file, hash with SHA-256, encrypt with Fernet",
                "category": "Write",
                "viewer": "Denied",
                "editor": "Allowed",
                "admin": "Allowed",
                "viewer_allowed": False,
                "editor_allowed": True,
                "admin_allowed": True,
                "interface": "IWritable.can_upload()",
            },
            {
                "id": "edit_own",
                "label": "Edit Own Files",
                "description": "Replace content and re-encrypt files owned by self",
                "category": "Write",
                "viewer": "Denied",
                "editor": "Allowed",
                "admin": "Allowed",
                "viewer_allowed": False,
                "editor_allowed": True,
                "admin_allowed": True,
                "interface": "IWritable.can_edit()",
            },
            {
                "id": "delete_own",
                "label": "Delete Own Files",
                "description": "Purge encrypted blob from storage vault",
                "category": "Write",
                "viewer": "Denied",
                "editor": "Allowed",
                "admin": "Allowed",
                "viewer_allowed": False,
                "editor_allowed": True,
                "admin_allowed": True,
                "interface": "IWritable.can_delete()",
            },
            {
                "id": "share_own",
                "label": "Share Own Files",
                "description": "Grant view or edit access to specific users",
                "category": "Share",
                "viewer": "Denied",
                "editor": "Allowed",
                "admin": "Allowed",
                "viewer_allowed": False,
                "editor_allowed": True,
                "admin_allowed": True,
                "interface": "IShareable.can_share()",
            },
            {
                "id": "encrypt",
                "label": "Encryption Center Operations",
                "description": "Trigger explicit encryption/re-encryption and checksum audit",
                "category": "Crypto",
                "viewer": "Denied",
                "editor": "Own Files",
                "admin": "All Files",
                "viewer_allowed": False,
                "editor_allowed": True,
                "admin_allowed": True,
                "interface": "ICryptoOperable.can_encrypt()",
            },
            {
                "id": "decrypt",
                "label": "In-Memory Decrypt & Preview",
                "description": "Decrypt ciphertext in memory for inline preview without disk leakage",
                "category": "Crypto",
                "viewer": "Accessible Files",
                "editor": "Accessible Files",
                "admin": "All Files",
                "viewer_allowed": True,
                "editor_allowed": True,
                "admin_allowed": True,
                "interface": "ICryptoOperable.can_decrypt()",
            },
            {
                "id": "approve_users",
                "label": "Approve / Reject Registrations",
                "description": "Gate system access, accept pending accounts, assign initial roles",
                "category": "Admin",
                "viewer": "Denied",
                "editor": "Denied",
                "admin": "Allowed",
                "viewer_allowed": False,
                "editor_allowed": False,
                "admin_allowed": True,
                "interface": "IAdministrable.can_approve_users()",
            },
            {
                "id": "manage_users",
                "label": "Manage Users & Quotas",
                "description": "Suspend, reactivate users, and configure user storage quotas",
                "category": "Admin",
                "viewer": "Denied",
                "editor": "Denied",
                "admin": "Allowed",
                "viewer_allowed": False,
                "editor_allowed": False,
                "admin_allowed": True,
                "interface": "IAdministrable.can_manage_users()",
            },
            {
                "id": "grant_permissions",
                "label": "Permission Overrides",
                "description": "Grant or revoke granular overrides per user via PermissionOverride",
                "category": "Admin",
                "viewer": "Denied",
                "editor": "Denied",
                "admin": "Allowed",
                "viewer_allowed": False,
                "editor_allowed": False,
                "admin_allowed": True,
                "interface": "IAdministrable.can_grant_permissions()",
            },
            {
                "id": "view_audit_log",
                "label": "View Audit Log & CSV Export",
                "description": "Inspect immutable telemetry and export audit trail to CSV",
                "category": "Admin",
                "viewer": "Denied",
                "editor": "Denied",
                "admin": "Allowed",
                "viewer_allowed": False,
                "editor_allowed": False,
                "admin_allowed": True,
                "interface": "IAdministrable.can_view_audit_log()",
            },
            {
                "id": "deploy_public_link",
                "label": "Deploy Public Link",
                "description": "Publish encrypted asset to an unauthenticated public link",
                "category": "Share",
                "viewer": "Denied",
                "editor": "Denied (Admin Restricted)",
                "admin": "Allowed",
                "viewer_allowed": False,
                "editor_allowed": False,
                "admin_allowed": True,
                "interface": "IAdministrable.can_deploy_public_link()",
            },
        ]

        return {
            "roles": roles,
            "capabilities": capabilities,
        }
