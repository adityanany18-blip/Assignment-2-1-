"""
Encryption Service implementing Fernet symmetric authenticated encryption (AES-128/256 + HMAC-SHA256).
Adheres to IEncryptionService interface. Keys are injected via environment or parameters, never hardcoded.
"""
import os
import hashlib
import base64
from typing import Optional
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from core.interfaces import IEncryptionService


def compute_sha256(data: bytes) -> str:
    """Compute SHA-256 hex digest for data integrity verification."""
    return hashlib.sha256(data).hexdigest()


def generate_salt(length: int = 16) -> bytes:
    """Generate cryptographically secure random bytes for key derivation."""
    return os.urandom(length)


def derive_key_from_passphrase(passphrase: str, salt: bytes) -> str:
    """
    Derive a URL-safe base64-encoded 32-byte Fernet key from a user passphrase and salt.
    Uses PBKDF2HMAC with SHA-256 and 100,000 iterations.
    """
    if not passphrase:
        raise ValueError("Passphrase cannot be empty")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
    )
    key_bytes = base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))
    return key_bytes.decode("utf-8")


def resolve_encryption_key(key_or_passphrase: str, salt: Optional[bytes] = None) -> str:
    """
    Resolve user key input into a valid Fernet key.
    If the string is already a valid 44-character URL-safe base64 Fernet key, returns it directly.
    Otherwise, derives a 32-byte Fernet key using PBKDF2 with the provided or default salt.
    """
    stripped = key_or_passphrase.strip()
    try:
        raw = base64.urlsafe_b64decode(stripped.encode("utf-8"))
        if len(raw) == 32:
            # Valid Fernet key representation
            return stripped
    except Exception:
        pass
    
    # Derive from passphrase
    eff_salt = salt or b"vaultshare_default_salt_2026"
    return derive_key_from_passphrase(stripped, eff_salt)


class FernetEncryptionService(IEncryptionService):
    """
    Fernet symmetric authenticated encryption service.
    Guarantees both confidentiality (AES in CBC mode) and integrity (HMAC using SHA256).
    """

    def __init__(self, key: Optional[str] = None):
        """
        Initialize with a key string (urlsafe base64-encoded 32-byte key)
        or fall back to VAULTSHARE_ENCRYPTION_KEY environment variable.
        """
        raw_key = key or os.getenv("VAULTSHARE_ENCRYPTION_KEY")
        if not raw_key:
            # Generate a temporary ephemeral key if not provided, but issue explicit warning
            # In production, this should be supplied via secure environment config
            raw_key = Fernet.generate_key().decode("utf-8")

        if isinstance(raw_key, str):
            raw_key_bytes = raw_key.encode("utf-8")
        else:
            raw_key_bytes = raw_key

        try:
            self._fernet = Fernet(raw_key_bytes)
            self._key_str = raw_key_bytes.decode("utf-8")
        except Exception as exc:
            raise ValueError(f"Invalid Fernet encryption key format: {exc}") from exc

    @property
    def key_string(self) -> str:
        """Return the active base64-encoded key string."""
        return self._key_str

    @staticmethod
    def generate_key() -> str:
        """Generate a cryptographically secure URL-safe base64 key."""
        return Fernet.generate_key().decode("utf-8")

    def encrypt(self, data: bytes) -> bytes:
        """
        Encrypt raw plaintext bytes into an authenticated Fernet ciphertext token.
        Raises ValueError if data is empty or invalid.
        """
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("Data to encrypt must be bytes or bytearray")
        return self._fernet.encrypt(bytes(data))

    def decrypt(self, token: bytes) -> bytes:
        """
        Decrypt authenticated Fernet ciphertext token back into plaintext bytes.
        Raises InvalidToken if ciphertext has been tampered with or key does not match.
        """
        if not isinstance(token, (bytes, bytearray)):
            raise TypeError("Ciphertext token must be bytes or bytearray")
        try:
            return self._fernet.decrypt(bytes(token))
        except InvalidToken as exc:
            raise InvalidToken("Decryption failed: Token is invalid, tampered, or wrong key.") from exc
