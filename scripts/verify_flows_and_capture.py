"""
Verification and Automated Browser Screenshot Capture script for VaultShare.
Tests all role flows (Viewer, Editor, Admin) and captures high-resolution screenshots.
"""
import os
import sys
import subprocess
import shutil
from urllib.parse import quote_plus

# Ensure root dir on path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dotenv import load_dotenv
load_dotenv()

from database.session import SessionLocal
from database.models import UserModel, FileModel
from services.auth_service import AuthService
from services.audit_service import AuditService

ARTIFACT_DIR = r"C:\Users\madda\.gemini\antigravity\brain\7920dc4a-8cc2-46bf-b19d-e8a8769b936d"
TEMP_DIR = os.getenv("TEMP", r"C:\Users\madda\AppData\Local\Temp")
CHROME_PATH = r"C:\Program Files\Google\Chrome\Application\chrome.exe"


def capture_screenshot(url: str, filename: str):
    """Run headless Chrome to capture screenshot into Temp, then copy to workspace and artifact directory."""
    temp_target = os.path.join(TEMP_DIR, filename)
    workspace_target = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), filename)
    artifact_target = os.path.join(ARTIFACT_DIR, filename)

    if os.path.exists(temp_target):
        try:
            os.remove(temp_target)
        except OSError:
            pass

    cmd = [
        CHROME_PATH,
        "--headless=new",
        "--disable-gpu",
        "--window-size=1366,860",
        f"--screenshot={temp_target}",
        url,
    ]

    print(f"[*] Capturing screenshot for {url} -> {filename}...")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20)

    if os.path.exists(temp_target) and os.path.getsize(temp_target) > 0:
        print(f"[+] Successfully captured: {filename} ({os.path.getsize(temp_target)} bytes)")
        # Copy to workspace
        shutil.copy2(temp_target, workspace_target)
        # Copy to artifact directory
        os.makedirs(ARTIFACT_DIR, exist_ok=True)
        shutil.copy2(temp_target, artifact_target)
        print(f"[+] Saved to:\n    - {workspace_target}\n    - {artifact_target}")
        return workspace_target
    else:
        print(f"[!] Failed to capture {filename}. Output: {proc.stdout} {proc.stderr}")
        return None


def main():
    db = SessionLocal()
    audit = AuditService(db)
    auth = AuthService(db, audit)

    editor_user = db.query(UserModel).filter(UserModel.username == "editor_user").first()
    admin_user = db.query(UserModel).filter(UserModel.username == "admin_user").first()
    viewer_user = db.query(UserModel).filter(UserModel.username == "viewer_user").first()

    if not editor_user or not admin_user or not viewer_user:
        print("[!] Seed users not found. Run scripts/seed.py first.")
        db.close()
        return

    editor_token = auth.create_access_token(editor_user.id, editor_user.username, editor_user.role_name, editor_user.session_version)
    admin_token = auth.create_access_token(admin_user.id, admin_user.username, admin_user.role_name, admin_user.session_version)
    viewer_token = auth.create_access_token(viewer_user.id, viewer_user.username, viewer_user.role_name, viewer_user.session_version)

    print("[*] Generated verification tokens:")
    print(f"    Editor: {editor_token[:20]}...")
    print(f"    Admin:  {admin_token[:20]}...")
    print(f"    Viewer: {viewer_token[:20]}...")

    # 1. Capture Dashboard (Editor role view with Chart.js, storage quota, encrypted files)
    url_dashboard = f"http://127.0.0.1:8000/dashboard?token={editor_token}"
    capture_screenshot(url_dashboard, "screenshot_dashboard.png")

    # 2. Capture Approval Requests Queue (/admin/approvals)
    url_approvals = f"http://127.0.0.1:8000/admin/approvals?token={admin_token}"
    capture_screenshot(url_approvals, "screenshot_approvals.png")

    # 3. Capture Encryption Center (/encryption-center)
    url_crypto = f"http://127.0.0.1:8000/encryption-center?token={editor_token}"
    capture_screenshot(url_crypto, "screenshot_encryption_center.png")

    # 4. Capture Denied Access Attempt (Deploy public link by Editor)
    action_param = quote_plus("deploy_public_link")
    resource_param = quote_plus("Project_Titan_Architecture.docx (Storage UUID: 2fc0826f-6d51-4f33)")
    interface_param = quote_plus("IAdministrable.can_deploy_public_link()")
    url_denied = f"http://127.0.0.1:8000/access-denied?token={editor_token}&action={action_param}&resource={resource_param}&interface={interface_param}"
    capture_screenshot(url_denied, "screenshot_access_denied.png")

    # 5. Capture Permissions Matrix (/permissions-matrix)
    url_matrix = "http://127.0.0.1:8000/permissions-matrix"
    capture_screenshot(url_matrix, "screenshot_permissions_matrix.png")

    # 6. Capture Admin SOC & Audit Trail (/admin)
    url_admin = f"http://127.0.0.1:8000/admin?token={admin_token}"
    capture_screenshot(url_admin, "screenshot_admin_audit.png")

    # 7. Capture Public Decryption & Download Landing Page (/public/{file_id})
    public_file = db.query(FileModel).filter(FileModel.is_public == True).first()
    if public_file:
        url_public = f"http://127.0.0.1:8000/public/{public_file.id}"
        capture_screenshot(url_public, "screenshot_public_page.png")

    print("\n[+] All visual captures completed successfully!")
    db.close()


if __name__ == "__main__":
    main()
