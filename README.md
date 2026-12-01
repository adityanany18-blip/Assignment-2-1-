# VaultShare: Secure-by-Design Encrypted File Sharing

> **VaultShare** is an enterprise-grade, secure-by-design file sharing system demonstrating zero-trust access control, object-oriented polymorphic role hierarchies, admin-controlled approval workflows, and cryptographic encryption at rest.

---

## Table of Contents
1. [Core Architectural Principles](#core-architectural-principles)
2. [UML Class Hierarchy & OOP Model](#uml-class-hierarchy--oop-model)
3. [Admin Approval Workflow & Access Governance](#admin-approval-workflow--access-governance)
4. [Granular Permission Overrides (`PermissionOverride`)](#granular-permission-overrides-permissionoverride)
5. [Visual Theme & Customization (`theme.css`)](#visual-theme--customization-themecss)
6. [Role-Aware Dashboard & Interactive Analytics](#role-aware-dashboard--interactive-analytics)
7. [Cryptographic Operations Center](#cryptographic-operations-center)
8. [Threat Model & Security Mitigations (STRIDE / OWASP)](#threat-model--security-mitigations-stride--owasp)
9. [Role Capabilities Matrix](#role-capabilities-matrix)
10. [Demo Credentials & Quick Start](#demo-credentials--quick-start)
11. [Installation & Setup](#installation--setup)
12. [Verification & Test Suite](#verification--test-suite)
13. [Project Directory Layout](#project-directory-layout)

---

## Core Architectural Principles

VaultShare adheres to fundamental secure engineering tenets:
- **Separation of Concerns**: Domain logic lives exclusively in the `core/` package, with **zero** dependencies on web frameworks (FastAPI) or database engines (SQLAlchemy).
- **Interface Segregation Principle (ISP)**: Granular, abstract capability interfaces (`IReadable`, `IWritable`, `IShareable`, `ICryptoOperable`, `IAdministrable`, `IEncryptionService`).
- **Liskov Substitution & Pure Polymorphism**: Authorization queries (`user.has_permission(action, resource)`) execute purely via polymorphic method dispatch. There are **zero** `if user.role_name == "admin"` conditional chains.
- **Fail-Safe Defaults & Least Privilege**: Accounts default to `PENDING` and must be explicitly approved by an Administrator. Operations are denied unless explicitly permitted.
- **Encryption at Rest**: All stored payloads are encrypted using Fernet (AES-128/256-CBC with HMAC-SHA256 authenticated encryption) before touching the disk.
- **Cryptographic Integrity**: Plaintext SHA-256 hashes are calculated prior to encryption and validated following decryption.
- **Session Versioning & Instant Invalidation**: Status modifications, role shifts, or suspensions increment `session_version`, instantly invalidating active JWT tokens server-side.

---

## UML Class Hierarchy & OOP Model

### Interfaces (`core/interfaces.py`)
```
       <<interface>>                 <<interface>>                 <<interface>>
         IReadable                     IWritable                    IShareable
    +can_view(file)               +can_upload()                +can_share(file, user)
    +can_download(file)           +can_edit(file)
                                  +can_delete(file)
             ▲                             ▲                             ▲
             │                             │                             │
    ┌────────┴────────┬────────────────────┴────────┬────────────────────┴────────┐
    │                 │                             │                             │
<<interface>>   <<interface>>                 <<interface>>                 <<interface>>
ICryptoOperable IAdministrable             IEncryptionService              IHashService
+can_encrypt()  +can_approve_users()          +encrypt(bytes)               +compute_sha256()
+can_decrypt()  +can_manage_users()           +decrypt(bytes)
                +can_assign_roles()
                +can_grant_permissions()
                +can_view_audit_log()
```

### Domain Role Hierarchy (`core/roles.py`)
```
                 ┌─────────────────────────────────────────────────────────┐
                 │                      <<abstract>>                       │
                 │                          User                           │
                 ├─────────────────────────────────────────────────────────┤
                 │ + id: int                                               │
                 │ + username: str                                         │
                 │ + email: str                                            │
                 │ + password_hash: str                                    │
                 │ + role_name: str                                        │
                 │ + status: str (PENDING / APPROVED / REJECTED / SUSPEND) │
                 │ + permission_override: Optional[PermissionOverride]     │
                 ├─────────────────────────────────────────────────────────┤
                 │ + is_active: bool                                       │
                 │ + get_permissions(): List[str]                          │
                 │ + has_permission(action, resource=None): bool           │
                 └────────────────────────────▲────────────────────────────┘
                                              │
                 ┌────────────────────────────┴────────────────────────────┐
                 │                         Viewer                          │
                 │                 (implements IReadable)                  │
                 ├─────────────────────────────────────────────────────────┤
                 │ + can_view(file): bool                                  │
                 │ + can_download(file): bool                              │
                 │ + has_permission("view" | "download")                   │
                 └────────────────────────────▲────────────────────────────┘
                                              │ inherits
                 ┌────────────────────────────┴────────────────────────────┐
                 │                         Editor                          │
                 │   (implements IWritable, IShareable, ICryptoOperable)   │
                 ├─────────────────────────────────────────────────────────┤
                 │ + can_upload(): bool                                    │
                 │ + can_edit(file): bool            [own or shared edit]  │
                 │ + can_delete(file): bool          [own files only]      │
                 │ + can_share(file, user): bool     [own files only]      │
                 │ + can_encrypt(file): bool         [own files only]      │
                 │ + can_decrypt(file): bool         [accessible files]    │
                 └────────────────────────────▲────────────────────────────┘
                                              │ inherits
                 ┌────────────────────────────┴────────────────────────────┐
                 │                          Admin                          │
                 │               (implements IAdministrable)               │
                 ├─────────────────────────────────────────────────────────┤
                 │ + can_approve_users(): bool                             │
                 │ + can_manage_users(): bool                              │
                 │ + can_assign_roles(): bool                              │
                 │ + can_grant_permissions(): bool                         │
                 │ + can_view_audit_log(): bool                            │
                 │ + Universal access override on all vault assets         │
                 └─────────────────────────────────────────────────────────┘
```

---

## Admin Approval Workflow & Access Governance

VaultShare implements a strict **Admin-Gated Approval Model**:

```
[ User Registers ] 
         │
         ▼
[ Status = PENDING ] ──(Cannot Login / Token Rejected)──► [ Waiting Approval Screen ]
         │
         ▼
[ Admin Reviews Approval Queue (/admin/approvals) ]
         │
         ├────────────────────────────────────────┬────────────────────────────────────────┐
         ▼                                        ▼                                        ▼
   [ Action: APPROVE ]                     [ Action: REJECT ]                 [ Action: APPROVE CUSTOM ]
  - Assign Role (Viewer/Editor/Admin)     - Provide Rejection Reason         - Layer PermissionOverrides
  - Status -> APPROVED                    - Status -> REJECTED               - Explicit Grants/Revokes
  - Ready for Vault Access                - Reason shown on login            - Status -> APPROVED
```

1. **Pending Registration Gate**: Any newly registered account is set to `status = 'PENDING'`. Attempts to log in receive `ACCOUNT_PENDING` and are redirected to the dedicated `/waiting-approval` lifecycle screen.
2. **Admin Approvals Queue (`/admin/approvals`)**: Security administrators inspect pending signups, assign their base role (`Viewer` or `Editor`), or reject with a documented rationale.
3. **Session Invalidation**: When an administrator suspends an account, changes a user's role, or updates permissions, the user's `session_version` integer increments. Active JWT tokens carrying previous versions are immediately rejected server-side.

---

## Granular Permission Overrides (`PermissionOverride`)

The Administrator holds absolute authority over individual capabilities through the `PermissionOverride` domain class:
- **Layered Security**: Overrides sit on top of default role capabilities without mutating the underlying class hierarchy.
- **Revocations Take Precedence**: Explicit revocations always override role defaults (e.g., an Editor can be restricted from deleting files).
- **Explicit Grants**: A Viewer can be granted singular upload capability without elevating them to full Editor status.

```python
# Core Domain Override Layer
class PermissionOverride:
    def __init__(self, user_id: int = 0, granted: Optional[Set[str]] = None, revoked: Optional[Set[str]] = None):
        self.granted = {p.lower() for p in (granted or set())}
        self.revoked = {p.lower() for p in (revoked or set())}

    def check_override(self, action: str) -> Optional[bool]:
        if action in self.revoked:
            return False  # Revocation takes precedence
        if action in self.granted:
            return True   # Explicit grant
        return None       # Fall back to role hierarchy polymorphism
```

---

## Visual Theme & Customization (`theme.css`)

All color palettes, elevations, and role-colored badges are centralized in `web/static/css/theme.css`:
- **Single Source of Truth**: Re-skin the entire application by editing CSS custom properties in one file.
- **Default Dark Palette**:
  - Deep Navy Background: `#0B1220`
  - Card Surface: `#111A2E`
  - Primary Accent Teal: `#14B8A6`
  - Secondary Accent Violet: `#8B5CF6`
  - Success Green: `#22C55E`
  - Warning Amber: `#F59E0B`
  - Danger Red: `#EF4444`
  - Text Off-White: `#E5E7EB`
- **Role-Colored Badges**:
  - `Admin`: Violet (`#8B5CF6`)
  - `Editor`: Teal (`#14B8A6`)
  - `Viewer`: Slate / Blue-Grey (`#64748B`)
- **Light / Dark Mode Toggle**: Supported via `data-theme="light"` and `data-theme="dark"` with persistent local storage.

---

## Role-Aware Dashboard & Interactive Analytics

The dashboard adapts dynamically to the authenticated persona:
- **Storage Quota Progress Bar**: Displays individual capacity consumption (Used MB / Quota MB) with real-time percentage indicators.
- **Onboarding Checklist**: Step-by-step guidance for new users covering encryption, sharing, and permission verification.
- **Chart.js Interactive Visualizations**:
  - **Uploads Over Time**: Smooth linear trend chart tracking ingestion volume.
  - **Files by Category**: Interactive doughnut chart breaking down assets by MIME category.
  - **Vault Contributors**: Bar chart displaying files uploaded across teammates.
  - **Allowed vs. Denied Security Actions (Admin Only)**: Real-time telemetry monitoring policy triggers and breach attempts.
- **Multi-Step Upload Animation**: Simulates the 4-step pipeline (Ingest -> SHA-256 Digest -> AES-256 Fernet Cipher -> UUID Vault Write).

---

## Side-by-Side Decryption Comparison & Public Link Deployment

### 1. Side-by-Side Decryption Comparison Viewer
VaultShare includes an interactive cryptographic audit modal (`#sideBySideModal`) accessible via the **Decrypt & View** action on both the Dashboard and the Encryption Center:
- **Left Column (Raw Ciphertext at Rest)**: Streams the exact byte sequence stored on disk (`.vault` blob) directly from volume storage, demonstrating authenticated ciphertext tokens with PKCS7 padding and HMAC-SHA256 signature.
- **Right Column (In-Memory Plaintext Stream)**: Streams the decrypted payload directly in RAM buffer with zero disk leakage, verifying cryptographic integrity via live SHA-256 checksum comparison.
- **Instant Controls**: 1-click plaintext clipboard copy and direct download button.

### 2. Action Buttons Palette & Ergonomics
All table action buttons feature high-contrast, purpose-driven glowing styling defined in `theme.css`:
- **Decrypt & View**: Cyan / Teal Glow (`.btn-action-view`) — opens side-by-side decryption viewer
- **Download Decrypted**: Emerald Green Glow (`.btn-action-download`) — streams decrypted payload to disk
- **Deploy / Copy Public Link**: Electric Violet / Purple (`.btn-action-public`) — manages anonymous public URLs
- **Share File**: Sky Blue (`.btn-action-share`) — opens role-aware user sharing dialog
- **Replace / Edit Content**: Amber (`.btn-action-edit`) — re-encrypts updated file in place
- **Delete File**: High-contrast Rose / Red (`.btn-action-delete`) — permanent purge with confirmation

### 3. Deploy Public Link (Admin-Controlled Sharing)
- Administrators can deploy zero-auth public links (`/public/{file_id}`) for any encrypted file.
- Non-administrators (Editors and Viewers) attempting to deploy public links are blocked server-side by policy (HTTP 403 Forbidden) and logged in audit telemetry (`PUBLIC_LINK_DEPLOY_DENIED`).
- Public visitors navigate to `/public/{file_id}` to access a dedicated landing page featuring the Side-by-Side Decryption Comparison view and 1-click decrypted download (`/public/{file_id}/download`) with zero registration required.
- Administrators can revoke public links at any time with a single click, immediately returning the document to private status.

---

## Cryptographic Operations Center

The **Encryption Center** (`/encryption-center`) provides operational visibility for Editors and Administrators:
1. **Pipeline Visualizer**: Displays zero-knowledge in-memory streaming, SHA-256 digest computation, and AES-256 Fernet authenticated encryption.
2. **In-Memory Decryption & Preview**: Allows authorized users to inspect file plaintext in RAM without writing unencrypted bytes to disk.
3. **Cryptographic Inventory**: Lists active ciphers, recorded SHA-256 digests, and last crypto operations.
4. **Key Rotation & Re-encryption**: Allows manual re-encryption of stored files using current active cryptographic keys.

---

## Threat Model & Security Mitigations (STRIDE / OWASP)

| Threat Category (STRIDE) | Attack Vector | VaultShare Mitigation |
|:---|:---|:---|
| **Spoofing Identity** | Credential brute-force, token forgery | 12-round Bcrypt password hashing, sliding-window rate limiting (max 5 failures per 5 minutes per IP/user), HTTP-only SameSite cookies, signed JWT with session versioning. |
| **Tampering with Data** | Ciphertext alteration, file tampering | Fernet HMAC-SHA256 authenticated encryption prevents ciphertext modification; SHA-256 digest verified upon download. Parameterized SQLAlchemy ORM prevents SQL injection. |
| **Repudiation** | Denying an unauthorized upload or deletion | `AuditLogModel` records every action (user, action, target resource, timestamp, client IP, status ALLOWED/DENIED). CSV export available for auditors. |
| **Information Disclosure** | Path traversal, disk theft, database exposure | AES-256 encryption at rest; randomized UUID storage; sanitized filenames; strict server-side polymorphic access checks. |
| **Denial of Service** | Storage exhaustion, malware upload | User storage quotas enforced; max file size limit (25 MB); blocked executable extensions (`.exe`, `.bat`, `.sh`, `.dll`); login rate limiter. |
| **Elevation of Privilege** | Force-browsing restricted endpoints, tampering role | Server-side polymorphic authorization enforced on every single endpoint (`user.has_permission`). Zero reliance on client-side hidden UI. |

---

## Role Capabilities Matrix

| Operation | Category | Viewer | Editor | Admin | Interface |
|:---|:---|:---:|:---:|:---:|:---|
| **View Metadata** | Read | Accessible Only | Own + Shared | All Vault Files | `IReadable.can_view()` |
| **Download & Decrypt** | Read | Accessible Only | Own + Shared | All Vault Files | `IReadable.can_download()` |
| **In-Memory Preview** | Read | Denied | Own + Shared | All Vault Files | `ICryptoOperable.can_decrypt()` |
| **Upload File** | Write | Denied | Allowed | Allowed | `IWritable.can_upload()` |
| **Edit / Replace File** | Write | Denied | Own + Shared Edit | All Vault Files | `IWritable.can_edit()` |
| **Delete File** | Write | Denied | Own Files Only | All Vault Files | `IWritable.can_delete()` |
| **Share File** | Share | Denied | Own Files Only | All Vault Files | `IShareable.can_share()` |
| **Re-Encrypt File** | Crypto | Denied | Own Files Only | All Vault Files | `ICryptoOperable.can_encrypt()` |
| **Deploy Public Link** | Share | Denied | Denied | Allowed | `IAdministrable.can_deploy_public_link()` |
| **Approve Registrations**| Admin | Denied | Denied | Allowed | `IAdministrable.can_approve_users()` |
| **Manage Users & Quota** | Admin | Denied | Denied | Allowed | `IAdministrable.can_manage_users()` |
| **Assign Roles & Overrides**| Admin | Denied | Denied | Allowed | `IAdministrable.can_assign_roles()` |
| **Export Audit Logs (CSV)** | Admin | Denied | Denied | Allowed | `IAdministrable.can_view_audit_log()` |

---

## Demo Credentials & Quick Start

The database seed initializes pre-configured demo personas:

| Role | Username | Email | Password | Lifecycle Status | Primary Capabilities |
|:---|:---|:---|:---|:---|:---|
| **Admin** | `admin_user` | `admin@vaultshare.io` | `Admin!12345` | **APPROVED** | Universal vault access, user approvals, quota editing, audit export |
| **Editor** | `editor_user` | `editor@vaultshare.io` | `Editor!12345` | **APPROVED** | Upload documents, in-memory preview, share own files, re-encrypt |
| **Viewer** | `viewer_user` | `viewer@vaultshare.io` | `Viewer!12345` | **APPROVED** | Read-only access to files explicitly shared with them |
| **Pending** | `pending_user` | `pending@vaultshare.io` | `Pending!12345` | **PENDING** | Demonstrates the approval gate and review queue |

*Tip: The login page includes 1-click instant demo profile buttons for all 4 accounts.*

---

## Installation & Setup

### 1. Prerequisites
- Python 3.11+
- Virtual environment (recommended)

### 2. Configure Environment
```bash
cp .env.example .env
```
Ensure your `.env` contains:
```ini
SECRET_KEY=5e92738125da1d908cb0f6fcd45dc7a75f13affe9c1be91c2520fdceb804751e
VAULTSHARE_ENCRYPTION_KEY=biiRRj3i8MrJpS_bopT4MCZLSLM-OFm1-KcT-Wp9i_E=
ADMIN_USERNAME=admin_user
ADMIN_EMAIL=admin@vaultshare.io
ADMIN_PASSWORD=Admin!12345
DEFAULT_USER_QUOTA_MB=50
DATABASE_URL=sqlite:///./vaultshare.db
HOST=127.0.0.1
PORT=8000
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Initialize Database & Seed Vault Assets
```bash
python scripts/seed.py
```

### 5. Launch the Server
```bash
python scripts/run.py
```
Access the application at **`http://127.0.0.1:8000`**.

---

## Verification & Test Suite

Run the full automated test suite with pytest:
```bash
python -m pytest tests/ -v
```

All 30 tests cover:
- **Role Hierarchy & Polymorphism** (`tests/test_roles.py`): Verifies `Viewer`, `Editor`, `Admin` permissions, inactive status checks, and `PermissionOverride` dynamic layering.
- **Cryptographic Operations** (`tests/test_encryption.py`): Validates Fernet AES-256 roundtrips, key verification, ciphertext tampering rejection, and SHA-256 integrity match.
- **Business Services** (`tests/test_services.py`): Tests password strength validation, sliding-window rate limiting, registration, the full admin approval/rejection lifecycle, quota checks, and file encryption at rest.
- **API Controllers & Authorization** (`tests/test_api.py`): Verifies endpoint security, CSRF protection, audit logging for unauthorized actions, side-by-side ciphertext/plaintext previews, public link deployment, anonymous downloads, and public link revocation.

---

## Project Directory Layout

```
vaultshare/
├── core/                               # Independent domain logic (Zero web dependencies)
│   ├── __init__.py
│   ├── interfaces.py                   # IReadable, IWritable, IAdministrable, IShareable, ICryptoOperable
│   ├── encryption.py                   # FernetEncryptionService, compute_sha256
│   ├── roles.py                        # User, Viewer, Editor, Admin, PermissionOverride
│   └── factory.py                      # UserFactory, PermissionFactory
├── database/                           # Persistence layer (SQLAlchemy ORM + SQLite)
│   ├── __init__.py
│   ├── session.py                      # Engine, SessionLocal, Base, get_db
│   └── models.py                       # UserModel, UserOverrideModel, FileModel, FileShareModel, AuditLogModel
├── services/                           # Business services layer (Dependency injection)
│   ├── __init__.py
│   ├── audit_service.py                # AuditService (Security telemetry, query logs, CSV export)
│   ├── auth_service.py                 # AuthService (Bcrypt, JWT, rate limiting, approval workflow)
│   └── file_service.py                 # FileService (Encrypted storage, ACL, quotas, Chart.js analytics)
├── web/                                # Presentation & API layer (FastAPI)
│   ├── __init__.py
│   ├── app.py                          # FastAPI factory, SecurityHeadersMiddleware
│   ├── dependencies.py                 # DI dependencies (get_current_user via UserFactory)
│   ├── static/
│   │   └── css/
│   │       └── theme.css               # Centralized visual CSS variables (Dark/Light themes)
│   ├── routes/
│   │   ├── auth_routes.py              # /login, /register, /logout, /waiting-approval
│   │   ├── file_routes.py              # /dashboard, /files/upload, /download, /encryption-center
│   │   ├── admin_routes.py             # /admin, /admin/approvals, /admin/audit/export-csv
│   │   └── view_routes.py              # /permissions-matrix, /access-denied, /health
│   └── templates/                      # Responsive Jinja2 templates
│       ├── base.html                   # Layout with theme toggle, role badges, approvals badge
│       ├── login.html                  # Sign in with instant 4-role demo profile selector
│       ├── register.html               # Registration form (defaults to PENDING)
│       ├── waiting_approval.html       # Identity verification tracker for pending accounts
│       ├── approval_requests.html      # Admin queue for approvals, overrides, and rejections
│       ├── dashboard.html              # Role-aware dashboard with Chart.js charts & quota bar
│       ├── encryption_center.html      # Cryptographic pipeline visualizer & preview
│       ├── permissions_matrix.html     # Visual matrix of all 13 role capabilities
│       └── access_denied.html          # Policy breach feedback with security telemetry
├── storage/
│   └── encrypted_vault/                # AES-256 ciphertext blobs (<UUID>.vault)
├── tests/                              # Automated Pytest suite (28 passing tests)
│   ├── test_roles.py
│   ├── test_encryption.py
│   ├── test_services.py
│   └── test_api.py
├── scripts/
│   ├── seed.py                         # Seeds 4 demo users & encrypted sample files
│   ├── run.py                          # Launches Uvicorn development server
│   ├── verify_live_server.py           # Integration round-trip test against live server
│   └── verify_flows_and_capture.py     # Automated browser screenshot capture
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```
