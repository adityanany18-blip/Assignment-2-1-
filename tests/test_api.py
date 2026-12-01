"""
Unit and integration tests for Web Route Handlers and Controller logic.
Tests role permission enforcement, CSRF protection, and audit logging on API routes.
"""
import asyncio
import io
import pytest
from starlette.requests import Request
from fastapi import UploadFile
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from database.session import Base
from core.factory import UserFactory
from core.encryption import FernetEncryptionService
from services.audit_service import AuditService
from services.auth_service import AuthService
from services.file_service import FileService
from web.routes.auth_routes import login_action
from web.routes.file_routes import (
    dashboard_page,
    upload_file_action,
    download_file_action,
    deploy_public_link_action,
    revoke_public_link_action,
    preview_file_action,
    public_file_page,
    public_download_action,
)
from web.routes.admin_routes import admin_panel


def build_mock_request(path: str = "/", cookies: dict = None, headers: dict = None) -> Request:
    raw_headers = []
    if cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        raw_headers.append((b"cookie", cookie_str.encode()))

    if headers:
        for k, v in headers.items():
            raw_headers.append((k.lower().encode(), v.encode()))

    scope = {
        "type": "http",
        "method": "GET",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": raw_headers,
        "client": ("127.0.0.1", 12345),
    }
    return Request(scope)


@pytest.fixture
def api_test_env():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)
    db = Session()

    audit = AuditService(db)
    auth = AuthService(db, audit)
    enc = FernetEncryptionService()
    file_svc = FileService(db, enc, audit)

    # Seed users
    u_admin, _ = auth.register_user("admin_test", "admin@test.local", "Admin!12345", "admin", status="APPROVED")
    u_editor, _ = auth.register_user("editor_test", "editor@test.local", "Editor!12345", "editor", status="APPROVED")
    u_viewer, _ = auth.register_user("viewer_test", "viewer@test.local", "Viewer!12345", "viewer", status="APPROVED")

    admin_domain = UserFactory.from_orm(u_admin)
    editor_domain = UserFactory.from_orm(u_editor)
    viewer_domain = UserFactory.from_orm(u_viewer)

    yield {
        "db": db,
        "audit": audit,
        "auth": auth,
        "file_svc": file_svc,
        "admin": admin_domain,
        "editor": editor_domain,
        "viewer": viewer_domain,
    }
    db.close()


def test_auth_route_login_success_and_failure(api_test_env):
    auth_svc = api_test_env["auth"]
    req = build_mock_request(cookies={"csrf_token": "valid_token"})

    # Valid login
    res = login_action(
        request=req,
        response=None,
        username="admin_test",
        password="Admin!12345",
        csrf_token="valid_token",
        auth_service=auth_svc,
    )
    assert res.status_code == 302
    assert res.headers["location"] == "/dashboard"
    assert "access_token" in res.headers.get("set-cookie", "")

    # Invalid password
    res_fail = login_action(
        request=req,
        response=None,
        username="admin_test",
        password="WrongPassword99!",
        csrf_token="valid_token",
        auth_service=auth_svc,
    )
    assert res_fail.status_code == 401


def test_dashboard_file_listing_per_role(api_test_env):
    file_svc = api_test_env["file_svc"]
    admin = api_test_env["admin"]
    editor = api_test_env["editor"]
    viewer = api_test_env["viewer"]

    # Editor uploads a file
    f1 = file_svc.upload_file(editor, b"Editor confidential doc", "editor_doc.txt")
    # Admin uploads a file
    f2 = file_svc.upload_file(admin, b"Admin top secret doc", "admin_doc.txt")

    req = build_mock_request()

    # Admin dashboard sees both
    admin_dash = dashboard_page(req, current_user=admin, file_service=file_svc)
    assert admin_dash.status_code == 200

    # Viewer dashboard sees neither initially
    viewer_files = file_svc.list_accessible_files(viewer)
    assert len(viewer_files) == 0

    # Share f1 with viewer
    file_svc.share_file(editor, f1.id, viewer.username, "view")
    viewer_files_after = file_svc.list_accessible_files(viewer)
    assert len(viewer_files_after) == 1
    assert viewer_files_after[0].id == f1.id


def test_upload_route_permissions(api_test_env):
    file_svc = api_test_env["file_svc"]
    audit = api_test_env["audit"]
    viewer = api_test_env["viewer"]
    editor = api_test_env["editor"]

    req = build_mock_request(cookies={"csrf_token": "csrf123"})
    fake_upload = UploadFile(filename="test.txt", file=io.BytesIO(b"Hello secure world"))

    # Viewer attempt to upload -> Access Denied (HTTP 403)
    res_viewer = upload_file_action(
        request=req,
        file=fake_upload,
        csrf_token="csrf123",
        current_user=viewer,
        file_service=file_svc,
        audit_service=audit,
    )
    assert res_viewer.status_code == 403

    # Editor attempt to upload -> Allowed (Redirects to dashboard with success)
    fake_upload_editor = UploadFile(filename="editor_upload.pdf", file=io.BytesIO(b"PDF content"))
    res_editor = upload_file_action(
        request=req,
        file=fake_upload_editor,
        csrf_token="csrf123",
        current_user=editor,
        file_service=file_svc,
        audit_service=audit,
    )
    assert res_editor.status_code == 303
    assert "/dashboard" in res_editor.headers["location"]


def test_download_route_permissions(api_test_env):
    file_svc = api_test_env["file_svc"]
    audit = api_test_env["audit"]
    editor = api_test_env["editor"]
    viewer = api_test_env["viewer"]

    uploaded = file_svc.upload_file(editor, b"Secret Data For Editor", "editor_private.txt")
    req = build_mock_request()

    # Viewer attempts to download editor's private file -> 403
    res_denied = download_file_action(
        file_id=uploaded.id,
        request=req,
        current_user=viewer,
        file_service=file_svc,
        audit_service=audit,
    )
    assert res_denied.status_code == 403

    # Editor downloads -> 200 StreamingResponse
    res_allowed = download_file_action(
        file_id=uploaded.id,
        request=req,
        current_user=editor,
        file_service=file_svc,
        audit_service=audit,
    )
    assert res_allowed.status_code == 200
    assert res_allowed.headers["x-sha256-checksum"] == uploaded.checksum_sha256


def test_deploy_public_link_route_role_enforcement(api_test_env):
    file_svc = api_test_env["file_svc"]
    audit = api_test_env["audit"]
    editor = api_test_env["editor"]
    admin = api_test_env["admin"]

    f = file_svc.upload_file(editor, b"File content", "deploy_test.txt")
    req = build_mock_request(cookies={"csrf_token": "token123"})

    # Editor tries to deploy public link -> Access Denied 403
    res_editor = deploy_public_link_action(
        file_id=f.id,
        request=req,
        csrf_token="token123",
        current_user=editor,
        file_service=file_svc,
        audit_service=audit,
    )
    assert res_editor.status_code == 403

    # Check audit log recorded this breach attempt
    logs = audit.get_logs(action_filter="PUBLIC_LINK_DEPLOY_DENIED")
    assert len(logs) >= 1
    assert logs[0].username == editor.username
    assert logs[0].status == "DENIED"

    # Admin deploys public link -> 303 Redirect to dashboard
    res_admin = deploy_public_link_action(
        file_id=f.id,
        request=req,
        csrf_token="token123",
        current_user=admin,
        file_service=file_svc,
        audit_service=audit,
    )
    assert res_admin.status_code == 303


def test_admin_panel_access_enforcement(api_test_env):
    db = api_test_env["db"]
    audit = api_test_env["audit"]
    viewer = api_test_env["viewer"]
    editor = api_test_env["editor"]
    admin = api_test_env["admin"]

    req = build_mock_request()

    # Viewer denied
    res_viewer = admin_panel(req, current_user=viewer, db=db, audit_service=audit)
    assert res_viewer.status_code == 403

    # Editor denied
    res_editor = admin_panel(req, current_user=editor, db=db, audit_service=audit)
    assert res_editor.status_code == 403

    # Admin allowed
    res_admin = admin_panel(req, current_user=admin, db=db, audit_service=audit)
    assert res_admin.status_code == 200


def test_side_by_side_preview_and_ciphertext(api_test_env):
    file_svc = api_test_env["file_svc"]
    admin = api_test_env["admin"]
    req = build_mock_request()

    uploaded = file_svc.upload_file(admin, b"Confidential Payload Content 12345", "report.txt")
    res = preview_file_action(file_id=uploaded.id, request=req, current_user=admin, file_service=file_svc)
    assert res.status_code == 200
    
    import json
    data = json.loads(res.body.decode())
    assert data["filename"] == "report.txt"
    assert "Confidential Payload" in data["preview_text"]
    assert "ciphertext_sample" in data
    assert len(data["ciphertext_sample"]) > 10
    assert data["checksum"] == uploaded.checksum_sha256


def test_public_file_routes_lifecycle(api_test_env):
    file_svc = api_test_env["file_svc"]
    audit = api_test_env["audit"]
    admin = api_test_env["admin"]
    editor = api_test_env["editor"]
    req = build_mock_request(cookies={"csrf_token": "tok"})

    f = file_svc.upload_file(editor, b"Public Information Sheet", "info.txt")

    # Before deployment: public page access returns 403
    res_public_denied = public_file_page(file_id=f.id, request=req, file_service=file_svc, current_user=None)
    assert res_public_denied.status_code == 403

    # Admin deploys public link
    res_deploy = deploy_public_link_action(
        file_id=f.id,
        request=req,
        csrf_token="tok",
        current_user=admin,
        file_service=file_svc,
        audit_service=audit,
    )
    assert res_deploy.status_code == 303

    # Now anonymous public page access succeeds (HTTP 200)
    res_public_ok = public_file_page(file_id=f.id, request=req, file_service=file_svc, current_user=None)
    assert res_public_ok.status_code == 200

    # Anonymous public download succeeds (HTTP 200 StreamingResponse)
    res_dl = public_download_action(file_id=f.id, request=req, file_service=file_svc)
    assert res_dl.status_code == 200
    assert res_dl.headers["x-sha256-checksum"] == f.checksum_sha256

    # Admin revokes public link
    res_revoke = revoke_public_link_action(
        file_id=f.id,
        request=req,
        csrf_token="tok",
        current_user=admin,
        file_service=file_svc,
        audit_service=audit,
    )
    assert res_revoke.status_code == 303

    # Public page access is once again denied (HTTP 403)
    res_after_revoke = public_file_page(file_id=f.id, request=req, file_service=file_svc, current_user=None)
    assert res_after_revoke.status_code == 403


def test_star_action_route(api_test_env):
    from web.routes.file_routes import toggle_star_action
    file_svc = api_test_env["file_svc"]
    editor = api_test_env["editor"]
    req = build_mock_request(cookies={"csrf_token": "valid_token"}, headers={"referer": "/dashboard"})

    f = file_svc.upload_file(editor, b"Sample Document", "star_test.txt")
    assert f.is_starred is False

    res = toggle_star_action(
        file_id=f.id,
        request=req,
        csrf_token="valid_token",
        current_user=editor,
        file_service=file_svc,
    )
    assert res.status_code == 303
    assert f.is_starred is True


def test_crypto_playground_api_route(api_test_env):
    from web.routes.file_routes import crypto_playground_action
    editor = api_test_env["editor"]
    req = build_mock_request(cookies={"csrf_token": "valid_tok"})

    # Test encryption
    res_enc = crypto_playground_action(
        request=req,
        mode="encrypt",
        payload_text="Antigravity Secure Payload",
        secret_key="CustomPassphrase#123",
        csrf_token="valid_tok",
        current_user=editor,
    )
    assert res_enc.status_code == 200
    import json
    data_enc = json.loads(res_enc.body.decode())
    assert data_enc["status"] == "success"
    token = data_enc["result"]

    # Test decryption with same key
    res_dec = crypto_playground_action(
        request=req,
        mode="decrypt",
        payload_text=token,
        secret_key="CustomPassphrase#123",
        csrf_token="valid_tok",
        current_user=editor,
    )
    assert res_dec.status_code == 200
    data_dec = json.loads(res_dec.body.decode())
    assert data_dec["status"] == "success"
    assert data_dec["result"] == "Antigravity Secure Payload"


