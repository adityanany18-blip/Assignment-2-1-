"""
Seed script for VaultShare.
Initializes database schema and populates demo users:
- Admin (from .env): admin@vaultshare.io / Admin!12345 (Status: APPROVED)
- Editor:           editor@vaultshare.io / Editor!12345 (Status: APPROVED)
- Viewer:           viewer@vaultshare.io / Viewer!12345 (Status: APPROVED)
- Pending:          pending@vaultshare.io / Pending!12345 (Status: PENDING - for approval queue demo)
Also seeds sample files encrypted at rest with AES-256 Fernet to test role permissions.
"""
import os
import sys

# Ensure root directory is on python path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dotenv import load_dotenv
load_dotenv()

from database.session import Base, SessionLocal, engine
from database.models import UserModel, FileModel, FileShareModel
from core.factory import UserFactory
from core.encryption import FernetEncryptionService
from services.auth_service import AuthService
from services.file_service import FileService
from services.audit_service import AuditService


def seed_database():
    print("[*] Initializing database tables...")
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    audit_service = AuditService(db)
    auth_service = AuthService(db, audit_service)
    enc_service = FernetEncryptionService()
    file_service = FileService(db, enc_service, audit_service)

    admin_username = os.getenv("ADMIN_USERNAME", "admin_user")
    admin_email = os.getenv("ADMIN_EMAIL", "admin@vaultshare.io")
    admin_password = os.getenv("ADMIN_PASSWORD", "Admin!12345")

    print("[*] Checking existing demo users...")
    demo_users = [
        (admin_email, admin_username, admin_password, "admin", "APPROVED"),
        ("editor@vaultshare.io", "editor_user", "Editor!12345", "editor", "APPROVED"),
        ("viewer@vaultshare.io", "viewer_user", "Viewer!12345", "viewer", "APPROVED"),
        ("pending@vaultshare.io", "pending_user", "Pending!12345", "viewer", "PENDING"),
    ]

    created_users = {}
    for email, username, password, role, u_status in demo_users:
        existing = db.query(UserModel).filter(UserModel.email == email).first()
        if not existing:
            user, err = auth_service.register_user(
                username=username,
                email=email,
                password=password,
                role_name=role,
                status=u_status,
                ip_address="127.0.0.1",
            )
            if err:
                print(f"[!] Error creating {username}: {err}")
            else:
                print(f"[+] Created {role.upper()} user [{u_status}]: {username} ({email})")
                created_users[role] = user
        else:
            # Ensure status and role match
            existing.status = u_status
            existing.role_name = role
            db.commit()
            print(f"[i] User {username} ({role}) exists. Status: {u_status}.")
            created_users[role] = existing

    # Refresh instances
    admin_orm = db.query(UserModel).filter(UserModel.username == admin_username).first()
    editor_orm = db.query(UserModel).filter(UserModel.username == "editor_user").first()
    viewer_orm = db.query(UserModel).filter(UserModel.username == "viewer_user").first()

    admin_domain = UserFactory.from_orm(admin_orm)
    editor_domain = UserFactory.from_orm(editor_orm)
    viewer_domain = UserFactory.from_orm(viewer_orm)

    # Seed Sample Encrypted Files if none exist
    existing_file = db.query(FileModel).first()
    if not existing_file:
        print("[*] Seeding encrypted files at rest with Fernet AES-256...")

        # 1. Admin file
        file1_content = (
            b"# CONFIDENTIAL: VaultShare Security Audit Report 2026\n\n"
            b"Audit scope: Zero-Trust architecture verification and cryptographic integrity.\n"
            b"Status: All assets encrypted at rest using AES-128/256-CBC with HMAC-SHA256.\n"
            b"Sign-off: Chief Information Security Officer (CISO)\n"
        )
        f1 = file_service.upload_file(
            user=admin_domain,
            file_bytes=file1_content,
            original_filename="Corporate_Audit_2026.pdf",
            mime_type="application/pdf",
        )
        print(f"[+] Uploaded & Encrypted: Corporate_Audit_2026.pdf (Owner: {admin_domain.username})")

        # 2. Editor file - shared with Viewer
        file2_content = (
            b"# Project Titan: Core Microservice Architecture\n\n"
            b"This specification outlines high-throughput distributed transaction routing.\n"
            b"Shared with engineering team for implementation review.\n"
        )
        f2 = file_service.upload_file(
            user=editor_domain,
            file_bytes=file2_content,
            original_filename="Project_Titan_Architecture.docx",
            mime_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        )
        print(f"[+] Uploaded & Encrypted: Project_Titan_Architecture.docx (Owner: {editor_domain.username})")

        # Share f2 with viewer
        file_service.share_file(
            user=editor_domain,
            file_id=f2.id,
            target_username=viewer_domain.username,
            permission="view",
        )
        print(f"[+] Shared '{f2.original_filename}' with '{viewer_domain.username}' (View only)")

        # 3. Editor private file (not shared)
        file3_content = (
            b"Quarter,Projected Revenue,Actual Margin\n"
            b"Q1,1200000,42%\n"
            b"Q2,1450000,45%\n"
            b"Q3,1800000,48%\n"
            b"Q4,2300000,52%\n"
        )
        f3 = file_service.upload_file(
            user=editor_domain,
            file_bytes=file3_content,
            original_filename="Financial_Forecast_Q4.xlsx",
            mime_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
        print(f"[+] Uploaded & Encrypted: Financial_Forecast_Q4.xlsx (Owner: {editor_domain.username}) [Private]")

        # 4. Security Guidelines document (publicly accessible)
        file4_content = (
            b"# VaultShare Security Best Practices & Developer Guidelines\n\n"
            b"1. Always enforce authorization server-side in domain services.\n"
            b"2. Never commit cryptographic secret keys to git.\n"
            b"3. Verify SHA-256 integrity digests after every decryption.\n"
            b"4. Follow the Principle of Least Privilege (PoLP).\n"
        )
        f4 = file_service.upload_file(
            user=admin_domain,
            file_bytes=file4_content,
            original_filename="Security_Compliance_Policy.md",
            mime_type="text/markdown",
            is_public=True,
        )
        print(f"[+] Uploaded & Encrypted: Security_Compliance_Policy.md (Public Vault Doc)")

    print("[*] Database seeding complete!")
    print("\n--- DEMO ACCOUNTS READY ---")
    print("1. Admin:   admin@vaultshare.io   / Admin!12345   [APPROVED]")
    print("2. Editor:  editor@vaultshare.io  / Editor!12345  [APPROVED]")
    print("3. Viewer:  viewer@vaultshare.io  / Viewer!12345  [APPROVED]")
    print("4. Pending: pending@vaultshare.io / Pending!12345 [PENDING - Admin Approval Queue]")


if __name__ == "__main__":
    seed_database()
