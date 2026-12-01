"""
VaultShare Core Domain Package.
Independent of web frameworks or database drivers.
"""
from core.interfaces import (
    IReadable,
    IWritable,
    IShareable,
    ICryptoOperable,
    IAdministrable,
    IEncryptionService,
)
from core.encryption import FernetEncryptionService, compute_sha256
from core.roles import User, Viewer, Editor, Admin, PermissionOverride
from core.factory import UserFactory, PermissionFactory

__all__ = [
    "IReadable",
    "IWritable",
    "IShareable",
    "ICryptoOperable",
    "IAdministrable",
    "IEncryptionService",
    "FernetEncryptionService",
    "compute_sha256",
    "User",
    "Viewer",
    "Editor",
    "Admin",
    "PermissionOverride",
    "UserFactory",
    "PermissionFactory",
]
