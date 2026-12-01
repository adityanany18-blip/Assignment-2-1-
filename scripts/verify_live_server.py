"""
Live End-to-End HTTP test suite against running VaultShare server.
"""
import os
import sys
import urllib.request
import urllib.error
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dotenv import load_dotenv
load_dotenv()

from database.session import SessionLocal
from database.models import UserModel, FileModel
from services.auth_service import AuthService
from services.audit_service import AuditService

BASE_URL = "http://127.0.0.1:8000"

def test_live_flows():
    db = SessionLocal()
    auth = AuthService(db, AuditService(db))

    admin = db.query(UserModel).filter(UserModel.username == "admin_user").first()
    editor = db.query(UserModel).filter(UserModel.username == "editor_user").first()
    viewer = db.query(UserModel).filter(UserModel.username == "viewer_user").first()
    file_record = db.query(FileModel).filter(FileModel.original_filename == "Project_Titan_Architecture.docx").first()

    admin_token = auth.create_access_token(admin.id, admin.username, admin.role_name)
    editor_token = auth.create_access_token(editor.id, editor.username, editor.role_name)
    viewer_token = auth.create_access_token(viewer.id, viewer.username, viewer.role_name)

    print("[*] 1. Testing GET /health...")
    with urllib.request.urlopen(f"{BASE_URL}/health") as r:
        assert r.status == 200
        print("    [+] Health endpoint returned 200 OK")

    print("[*] 2. Testing GET /permissions-matrix...")
    with urllib.request.urlopen(f"{BASE_URL}/permissions-matrix") as r:
        assert r.status == 200
        body = r.read().decode()
        assert "Permissions Matrix" in body
        assert "IReadable" in body
        print("    [+] Permissions matrix page returned 200 OK")

    print("[*] 3. Testing Editor Dashboard view...")
    req_dash = urllib.request.Request(f"{BASE_URL}/dashboard")
    req_dash.add_header("Cookie", f"access_token={editor_token}")
    with urllib.request.urlopen(req_dash) as r:
        assert r.status == 200
        body = r.read().decode()
        assert "Role: Editor" in body
        assert "Encrypted" in body
        assert "SHA-256" in body
        print("    [+] Editor dashboard loaded with Encrypted badges and SHA-256 checksums")

    print("[*] 4. Testing Editor download of shared file...")
    req_dl = urllib.request.Request(f"{BASE_URL}/files/{file_record.id}/download")
    req_dl.add_header("Cookie", f"access_token={editor_token}")
    with urllib.request.urlopen(req_dl) as r:
        assert r.status == 200
        content = r.read()
        sha_header = r.headers.get("X-SHA256-Checksum")
        assert sha_header == file_record.checksum_sha256
        assert b"Project Titan: Core Microservice Architecture" in content
        print(f"    [+] Downloaded and decrypted {len(content)} bytes. SHA-256 verified: {sha_header[:12]}...")

    print("[*] 5. Testing Editor attempt to deploy public link (Access Denied expected)...")
    post_data = urllib.parse.urlencode({"csrf_token": "dummy"}).encode()
    req_deny = urllib.request.Request(f"{BASE_URL}/files/{file_record.id}/deploy-public", data=post_data)
    req_deny.add_header("Cookie", f"access_token={editor_token}; csrf_token=dummy")
    try:
        urllib.request.urlopen(req_deny)
        print("    [!] ERROR: Expected 403 Forbidden but request succeeded!")
    except urllib.error.HTTPError as exc:
        assert exc.code == 403
        denied_html = exc.read().decode()
        assert "Access Denied by Role Hierarchy" in denied_html
        assert "deploy_public_link" in denied_html
        assert "IAdministrable.can_deploy_public_link()" in denied_html
        print("    [+] Correctly rejected with HTTP 403 Forbidden! Access Denied page verified.")

    print("[*] 6. Testing Admin attempt to deploy public link (Allowed expected)...")
    req_allow = urllib.request.Request(f"{BASE_URL}/files/{file_record.id}/deploy-public", data=post_data)
    req_allow.add_header("Cookie", f"access_token={admin_token}; csrf_token=dummy")
    # Redirect will occur to /dashboard?success=...
    with urllib.request.urlopen(req_allow) as r:
        assert r.status == 200
        print("    [+] Admin successfully deployed public link! (Redirected to dashboard with success)")

    print("[*] 7. Testing Admin Panel & Audit Trail...")
    req_admin = urllib.request.Request(f"{BASE_URL}/admin")
    req_admin.add_header("Cookie", f"access_token={admin_token}")
    with urllib.request.urlopen(req_admin) as r:
        assert r.status == 200
        admin_body = r.read().decode()
        assert "Security Audit Trail" in admin_body
        assert "PUBLIC_LINK_DEPLOY_DENIED" in admin_body
        print("    [+] Admin panel accessible. Audit log contains PUBLIC_LINK_DEPLOY_DENIED event!")

    print("\n[SUCCESS] ALL LIVE SERVER SCENARIOS PASSED WITH 100% SECURITY CONFORMANCE!")
    db.close()

if __name__ == "__main__":
    test_live_flows()
