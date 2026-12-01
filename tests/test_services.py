"""
Unit tests for AuthService, FileService, and AuditService using an in-memory SQLite database.
"""
import os
import shutil
import tempfile
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from database.session import Base
from database.models import UserModel, FileModel
from core.factory import UserFactory
from core.encryption import FernetEncryptionService, compute_sha256
from services.audit_service import AuditService
from services.auth_service import AuthService, RateLimiter
from services.file_service import FileService


@pytest.fixture
def test_db():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def temp_vault_dir():
    d = tempfile.mkdtemp(prefix="vault_test_")
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def audit_service(test_db):
    return AuditService(test_db)


@pytest.fixture
def auth_service(test_db, audit_service):
    return AuthService(test_db, audit_service)


@pytest.fixture
def file_service(test_db, audit_service, temp_vault_dir):
    enc = FernetEncryptionService()
    return FileService(test_db, enc, audit_service, storage_dir=temp_vault_dir)


def test_password_strength_validator():
    # Too short
    ok, err = AuthService.validate_password_strength("Short1!")
    assert not ok

    # Missing uppercase
    ok, err = AuthService.validate_password_strength("lowercase123!")
    assert not ok

    # Missing lowercase
    ok, err = AuthService.validate_password_strength("UPPERCASE123!")
    assert not ok

    # Missing digit
    ok, err = AuthService.validate_password_strength("NoDigitsHere!!")
    assert not ok

    # Missing special character
    ok, err = AuthService.validate_password_strength("NoSpecialChar123")
    assert not ok

    # Valid strong password
    ok, err = AuthService.validate_password_strength("VaultShare#2026Secure")
    assert ok
    assert err is None


def test_rate_limiter():
    rl = RateLimiter(max_attempts=3, window_seconds=10)
    user_key = "127.0.0.1:alice"

    assert rl.is_rate_limited(user_key)[0] is False
    rl.record_failure(user_key)
    rl.record_failure(user_key)
    assert rl.is_rate_limited(user_key)[0] is False

    rl.record_failure(user_key)
    # Third failure reached limit
    is_limited, rem = rl.is_rate_limited(user_key)
    assert is_limited is True
    assert rem > 0

    # Reset
    rl.reset(user_key)
    assert rl.is_rate_limited(user_key)[0] is False


def test_auth_service_admin_approval_workflow(auth_service):
    # 1. Register user defaults to PENDING
    user, err = auth_service.register_user("john_editor", "john@vault.local", "Editor!Password99", "editor")
    assert err is None
    assert user is not None
    assert user.status == "PENDING"
    assert user.role_name == "editor"

    # 2. Login fails because status is PENDING
    logged_in, err = auth_service.authenticate_user("john_editor", "Editor!Password99")
    assert logged_in is None
    assert err == "ACCOUNT_PENDING"

    # 3. Check pending users queue
    pending_list = auth_service.get_pending_users()
    assert len(pending_list) == 1
    assert pending_list[0].username == "john_editor"
    assert auth_service.get_pending_count() == 1

    # 4. Admin approves user
    approved = auth_service.approve_user(
        user_id=user.id,
        assigned_role="editor",
        admin_username="admin_user",
    )
    assert approved.status == "APPROVED"
    assert auth_service.get_pending_count() == 0

    # 5. Now login succeeds!
    logged_in, err = auth_service.authenticate_user("john_editor", "Editor!Password99")
    assert err is None
    assert logged_in.id == user.id

    # 6. Suspend user
    auth_service.suspend_user(user_id=user.id, admin_username="admin_user")
    logged_in, err = auth_service.authenticate_user("john_editor", "Editor!Password99")
    assert logged_in is None
    assert err == "ACCOUNT_SUSPENDED"

    # 7. Reactivate user
    auth_service.reactivate_user(user_id=user.id, admin_username="admin_user")
    logged_in, err = auth_service.authenticate_user("john_editor", "Editor!Password99")
    assert err is None
    assert logged_in.status == "APPROVED"


def test_auth_service_rejection(auth_service):
    user, _ = auth_service.register_user("bad_actor", "bad@vault.local", "BadActor!12345", "viewer")
    assert user.status == "PENDING"

    auth_service.reject_user(user.id, reason="Identity mismatch detected.", admin_username="admin_user")
    logged_in, err = auth_service.authenticate_user("bad_actor", "BadActor!12345")
    assert logged_in is None
    assert "ACCOUNT_REJECTED:Identity mismatch detected." in err


def test_jwt_lifecycle(auth_service):
    token = auth_service.create_access_token(user_id=42, username="crypto_admin", role_name="admin")
    assert isinstance(token, str)

    payload = auth_service.decode_access_token(token)
    assert payload is not None
    assert payload["sub"] == "42"
    assert payload["username"] == "crypto_admin"
    assert payload["role"] == "admin"


def test_file_upload_and_download(test_db, file_service, auth_service):
    # Create Editor user (status=APPROVED)
    orm_user, _ = auth_service.register_user("bob_edit", "bob@vault.local", "BobSecure!123", "editor", status="APPROVED")
    editor = UserFactory.from_orm(orm_user)

    data = b"Hello, this is top-secret data protected by Fernet AES-256."
    uploaded = file_service.upload_file(
        user=editor,
        file_bytes=data,
        original_filename="secret_blueprint.pdf",
        mime_type="application/pdf",
    )

    assert uploaded.id is not None
    assert uploaded.is_encrypted is True
    assert uploaded.checksum_sha256 == compute_sha256(data)

    # Verify physical file on disk is encrypted (NOT raw plaintext)
    disk_path = file_service._get_file_path(uploaded.stored_filename)
    with open(disk_path, "rb") as f:
        stored_bytes = f.read()
    assert stored_bytes != data
    assert b"Hello, this is top-secret" not in stored_bytes

    # Download and decrypt
    decrypted, meta = file_service.download_file(user=editor, file_id=uploaded.id)
    assert decrypted == data
    assert meta.original_filename == "secret_blueprint.pdf"


def test_file_permissions_enforcement(test_db, file_service, auth_service):
    # Register Viewer, Editor, Admin with status=APPROVED
    u_viewer, _ = auth_service.register_user("viewer_guy", "v@vault.local", "Viewer!123", "viewer", status="APPROVED")
    u_editor, _ = auth_service.register_user("editor_guy", "e@vault.local", "Editor!123", "editor", status="APPROVED")
    u_admin, _ = auth_service.register_user("admin_guy", "a@vault.local", "Admin!123", "admin", status="APPROVED")

    viewer = UserFactory.from_orm(u_viewer)
    editor = UserFactory.from_orm(u_editor)
    admin = UserFactory.from_orm(u_admin)

    # 1. Viewer upload should raise PermissionError
    with pytest.raises(PermissionError):
        file_service.upload_file(user=viewer, file_bytes=b"test", original_filename="test.txt")

    # 2. Editor uploads file
    file1 = file_service.upload_file(user=editor, file_bytes=b"content", original_filename="doc.txt")

    # 3. Viewer attempts to download unshared file -> PermissionError
    with pytest.raises(PermissionError):
        file_service.download_file(user=viewer, file_id=file1.id)

    # 4. Viewer cannot delete Editor's file
    with pytest.raises(PermissionError):
        file_service.delete_file(user=viewer, file_id=file1.id)

    # 5. Share with Viewer
    file_service.share_file(user=editor, file_id=file1.id, target_username="viewer_guy", permission="view")

    # Now Viewer can download!
    decrypted, _ = file_service.download_file(user=viewer, file_id=file1.id)
    assert decrypted == b"content"

    # But Viewer STILL cannot delete or edit
    with pytest.raises(PermissionError):
        file_service.edit_file(user=viewer, file_id=file1.id, new_bytes=b"tamper")
    with pytest.raises(PermissionError):
        file_service.delete_file(user=viewer, file_id=file1.id)

    # 6. Admin can edit and delete any file
    file_service.edit_file(user=admin, file_id=file1.id, new_bytes=b"admin replaced content")
    dec, _ = file_service.download_file(user=admin, file_id=file1.id)
    assert dec == b"admin replaced content"

    assert file_service.delete_file(user=admin, file_id=file1.id) is True


def test_disallowed_extension_rejected(auth_service, file_service):
    u_editor, _ = auth_service.register_user("mal_editor", "m@vault.local", "Editor!123", "editor", status="APPROVED")
    editor = UserFactory.from_orm(u_editor)

    with pytest.raises(ValueError, match="prohibited for security reasons"):
        file_service.upload_file(user=editor, file_bytes=b"malware", original_filename="malicious.exe")


def test_audit_service_logging(audit_service):
    entry = audit_service.log(
        action="TEST_ACTION",
        username="auditor",
        status="ALLOWED",
        details="Security self-test",
    )
    assert entry.id is not None
    assert entry.action == "TEST_ACTION"

    logs = audit_service.get_logs(action_filter="TEST_ACTION")
    assert len(logs) >= 1
    assert logs[0].username == "auditor"


def test_custom_key_upload_and_download(auth_service, file_service):
    u_editor, _ = auth_service.register_user("ck_editor", "ck@vault.local", "Editor!123", "editor", status="APPROVED")
    editor = UserFactory.from_orm(u_editor)

    payload = b"This data is encrypted with an end-user secret passphrase."
    file_record = file_service.upload_file(
        user=editor,
        file_bytes=payload,
        original_filename="secret_project.txt",
        custom_key="ProjectOrionPass!2026",
        key_hint="Orion launch code",
    )

    assert file_record.encryption_mode == "CUSTOM_KEY"
    assert file_record.custom_salt is not None
    assert file_record.key_hint == "Orion launch code"

    # Downloading without providing key fails
    with pytest.raises(ValueError, match="Decryption Key Required"):
        file_service.download_file(user=editor, file_id=file_record.id)

    # Downloading with wrong key fails
    with pytest.raises(ValueError, match="Decryption failed"):
        file_service.download_file(user=editor, file_id=file_record.id, key="WrongPassphrase!99")

    # Downloading with correct key succeeds
    decrypted, meta = file_service.download_file(user=editor, file_id=file_record.id, key="ProjectOrionPass!2026")
    assert decrypted == payload

    # Preview with correct key succeeds
    preview = file_service.preview_file(user=editor, file_id=file_record.id, key="ProjectOrionPass!2026")
    assert preview["preview_text"] == payload.decode("utf-8")
    assert preview["encryption_mode"] == "CUSTOM_KEY"
    assert preview["key_hint"] == "Orion launch code"


def test_star_mark_toggle_and_priority_sorting(auth_service, file_service):
    u_editor, _ = auth_service.register_user("star_editor", "star@vault.local", "Editor!123", "editor", status="APPROVED")
    editor = UserFactory.from_orm(u_editor)

    f1 = file_service.upload_file(user=editor, file_bytes=b"File One", original_filename="doc1.txt")
    f2 = file_service.upload_file(user=editor, file_bytes=b"File Two", original_filename="doc2.txt")

    assert f1.is_starred is False
    assert f2.is_starred is False

    # Star f1
    starred_f1 = file_service.toggle_star_file(user=editor, file_id=f1.id)
    assert starred_f1.is_starred is True

    # Starred file f1 must appear first in listing even though f2 was created after f1
    files = file_service.list_accessible_files(user=editor)
    assert files[0].id == f1.id
    assert files[0].is_starred is True

    # Unstar f1
    unstarred_f1 = file_service.toggle_star_file(user=editor, file_id=f1.id)
    assert unstarred_f1.is_starred is False


def test_change_password_and_admin_reset(auth_service):
    u_user, _ = auth_service.register_user("pwd_user", "pwd@vault.local", "OldPass!123", "viewer", status="APPROVED")
    init_version = u_user.session_version

    # Self change password: wrong current password fails
    with pytest.raises(ValueError, match="Current password is incorrect"):
        auth_service.change_password(
            user_id=u_user.id,
            current_password="WrongOldPassword!",
            new_password="NewSecurePass#2026",
            confirm_password="NewSecurePass#2026",
        )

    # Self change password: mismatch fails
    with pytest.raises(ValueError, match="do not match"):
        auth_service.change_password(
            user_id=u_user.id,
            current_password="OldPass!123",
            new_password="NewSecurePass#2026",
            confirm_password="DifferentPass#2026",
        )

    # Self change password: valid update succeeds
    updated_user = auth_service.change_password(
        user_id=u_user.id,
        current_password="OldPass!123",
        new_password="NewSecurePass#2026",
        confirm_password="NewSecurePass#2026",
    )
    assert updated_user.session_version == init_version + 1

    # Login with new password works
    auth_user = auth_service.authenticate_user("pwd_user", "NewSecurePass#2026")
    assert auth_user is not None

    # Admin reset password for any user
    admin_reset_user = auth_service.admin_reset_password(
        target_user_id=u_user.id,
        new_password="AdminSetPassword@2026",
        admin_username="admin",
    )
    assert admin_reset_user.session_version == init_version + 2

    # Verify login with admin-set password
    auth_after_reset = auth_service.authenticate_user("pwd_user", "AdminSetPassword@2026")
    assert auth_after_reset is not None

