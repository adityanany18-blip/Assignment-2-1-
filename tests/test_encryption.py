"""
Unit tests for FernetEncryptionService, cryptographic integrity, and tampering detection.
"""
import pytest
from cryptography.fernet import InvalidToken
from core.encryption import FernetEncryptionService, compute_sha256


def test_encryption_roundtrip():
    key = FernetEncryptionService.generate_key()
    service = FernetEncryptionService(key=key)

    original_text = b"Confidential financial statement: EBITDA is up 32%"
    ciphertext = service.encrypt(original_text)

    assert ciphertext != original_text
    assert len(ciphertext) > len(original_text)

    decrypted = service.decrypt(ciphertext)
    assert decrypted == original_text


def test_sha256_integrity_verification():
    service = FernetEncryptionService()
    payload = b"Top secret operational roadmap for VaultShare 2026"

    expected_hash = compute_sha256(payload)
    ciphertext = service.encrypt(payload)

    decrypted = service.decrypt(ciphertext)
    actual_hash = compute_sha256(decrypted)

    assert actual_hash == expected_hash


def test_ciphertext_tampering_fails():
    service = FernetEncryptionService()
    payload = b"Tamper-proof payload verification test"
    ciphertext = bytearray(service.encrypt(payload))

    # Tamper with a single byte in ciphertext
    ciphertext[-5] ^= 0xFF

    with pytest.raises(InvalidToken):
        service.decrypt(bytes(ciphertext))


def test_wrong_key_fails():
    key1 = FernetEncryptionService.generate_key()
    key2 = FernetEncryptionService.generate_key()

    service1 = FernetEncryptionService(key=key1)
    service2 = FernetEncryptionService(key=key2)

    payload = b"Secret data"
    ciphertext = service1.encrypt(payload)

    with pytest.raises(InvalidToken):
        service2.decrypt(ciphertext)


def test_invalid_data_types():
    service = FernetEncryptionService()
    with pytest.raises(TypeError):
        service.encrypt("Not bytes")

    with pytest.raises(TypeError):
        service.decrypt("Not bytes")


def test_pbkdf2_passphrase_derivation():
    from core.encryption import derive_key_from_passphrase, generate_salt
    salt = generate_salt(16)
    passphrase = "MySecretPassphrase!2026"
    key1 = derive_key_from_passphrase(passphrase, salt)
    key2 = derive_key_from_passphrase(passphrase, salt)
    assert key1 == key2
    assert len(key1) == 44  # Fernet key is 32 bytes URL-safe base64 encoded

    # Different salt produces a different cryptographic key
    other_salt = generate_salt(16)
    key3 = derive_key_from_passphrase(passphrase, other_salt)
    assert key1 != key3


def test_resolve_encryption_key():
    from core.encryption import resolve_encryption_key
    # 1. Resolves raw Fernet key directly
    raw_key = FernetEncryptionService.generate_key()  # returns str
    resolved_raw = resolve_encryption_key(raw_key)
    assert resolved_raw == raw_key

    # 2. Resolves human passphrase into valid Fernet key
    passphrase = "UltraSecureCustomKey#99"
    resolved_pass = resolve_encryption_key(passphrase)
    assert isinstance(resolved_pass, str)

    # 3. Roundtrip verification using derived key
    service = FernetEncryptionService(key=resolved_pass)
    payload = b"Top Secret Payload Decryption Test"
    encrypted = service.encrypt(payload)
    decrypted = service.decrypt(encrypted)
    assert decrypted == payload

