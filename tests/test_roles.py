"""
Unit tests for Core OOP Role Hierarchy and Polymorphic Permissions.
"""
import pytest
from core.roles import User, Viewer, Editor, Admin
from core.factory import UserFactory, PermissionFactory


class MockShare:
    def __init__(self, shared_with_user_id: int, permission: str = "view"):
        self.shared_with_user_id = shared_with_user_id
        self.permission = permission


class MockFile:
    def __init__(self, id: str, owner_id: int, shares=None, is_public: bool = False):
        self.id = id
        self.owner_id = owner_id
        self.shares = shares or []
        self.is_public = is_public


@pytest.fixture
def viewer_user():
    return UserFactory.create_user(
        id=10,
        username="alice_viewer",
        email="viewer@vaultshare.local",
        password_hash="hashed_pw",
        role_name="viewer",
    )


@pytest.fixture
def editor_user():
    return UserFactory.create_user(
        id=20,
        username="bob_editor",
        email="editor@vaultshare.local",
        password_hash="hashed_pw",
        role_name="editor",
    )


@pytest.fixture
def admin_user():
    return UserFactory.create_user(
        id=30,
        username="carol_admin",
        email="admin@vaultshare.local",
        password_hash="hashed_pw",
        role_name="admin",
    )


@pytest.fixture
def sample_files():
    # File owned by editor (id 20)
    editor_file = MockFile(id="f1", owner_id=20)
    # File owned by someone else (id 99), shared with viewer (id 10) for viewing
    shared_view_file = MockFile(
        id="f2",
        owner_id=99,
        shares=[MockShare(shared_with_user_id=10, permission="view")],
    )
    # File owned by someone else (id 99), shared with editor (id 20) for editing
    shared_edit_file = MockFile(
        id="f3",
        owner_id=99,
        shares=[MockShare(shared_with_user_id=20, permission="edit")],
    )
    # Private file owned by id 99, not shared with anyone
    private_file = MockFile(id="f4", owner_id=99)
    # Public file
    public_file = MockFile(id="f5", owner_id=99, is_public=True)

    return {
        "editor_file": editor_file,
        "shared_view_file": shared_view_file,
        "shared_edit_file": shared_edit_file,
        "private_file": private_file,
        "public_file": public_file,
    }


def test_factory_creates_correct_types():
    v = UserFactory.create_user(1, "v", "v@x.com", "h", "viewer")
    e = UserFactory.create_user(2, "e", "e@x.com", "h", "editor")
    a = UserFactory.create_user(3, "a", "a@x.com", "h", "admin")

    assert isinstance(v, Viewer)
    assert not isinstance(v, Editor)
    assert isinstance(e, Editor)
    assert isinstance(e, Viewer)
    assert isinstance(a, Admin)
    assert isinstance(a, Editor)

    with pytest.raises(ValueError):
        UserFactory.create_user(4, "x", "x@x.com", "h", "superhero")


def test_viewer_permissions(viewer_user, sample_files):
    # Viewer can view and download shared or public file
    assert viewer_user.has_permission("view", sample_files["shared_view_file"]) is True
    assert viewer_user.has_permission("download", sample_files["shared_view_file"]) is True
    assert viewer_user.has_permission("view", sample_files["public_file"]) is True

    # Viewer cannot view or download private unshared file
    assert viewer_user.has_permission("view", sample_files["private_file"]) is False
    assert viewer_user.has_permission("download", sample_files["private_file"]) is False

    # Viewer CANNOT upload, edit, delete, share, manage users
    assert viewer_user.has_permission("upload") is False
    assert viewer_user.has_permission("edit", sample_files["shared_view_file"]) is False
    assert viewer_user.has_permission("delete", sample_files["shared_view_file"]) is False
    assert viewer_user.has_permission("share", sample_files["shared_view_file"]) is False
    assert viewer_user.has_permission("manage_users") is False
    assert viewer_user.has_permission("assign_roles") is False
    assert viewer_user.has_permission("view_audit_log") is False

    # Check permission list
    perms = viewer_user.get_permissions()
    assert "view" in perms
    assert "download" in perms
    assert "upload" not in perms


def test_editor_permissions(editor_user, sample_files):
    # Editor can upload
    assert editor_user.has_permission("upload") is True

    # Editor can view & download their own file
    assert editor_user.has_permission("view", sample_files["editor_file"]) is True
    assert editor_user.has_permission("download", sample_files["editor_file"]) is True

    # Editor can edit their own file
    assert editor_user.has_permission("edit", sample_files["editor_file"]) is True

    # Editor can edit a file shared with "edit" permission
    assert editor_user.has_permission("edit", sample_files["shared_edit_file"]) is True

    # Editor CANNOT edit private unshared file
    assert editor_user.has_permission("edit", sample_files["private_file"]) is False

    # Editor can delete their own file
    assert editor_user.has_permission("delete", sample_files["editor_file"]) is True

    # Editor CANNOT delete other people's files, even if shared with edit permission
    assert editor_user.has_permission("delete", sample_files["shared_edit_file"]) is False
    assert editor_user.has_permission("delete", sample_files["private_file"]) is False

    # Editor can share own file, but cannot share another user's file
    assert editor_user.has_permission("share", sample_files["editor_file"]) is True
    assert editor_user.has_permission("share", sample_files["private_file"]) is False

    # Editor cannot perform administrative actions
    assert editor_user.has_permission("manage_users") is False
    assert editor_user.has_permission("assign_roles") is False
    assert editor_user.has_permission("view_audit_log") is False


def test_admin_permissions(admin_user, sample_files):
    # Admin has full access to ALL files
    assert admin_user.has_permission("view", sample_files["private_file"]) is True
    assert admin_user.has_permission("download", sample_files["private_file"]) is True
    assert admin_user.has_permission("upload") is True
    assert admin_user.has_permission("edit", sample_files["private_file"]) is True
    assert admin_user.has_permission("delete", sample_files["private_file"]) is True
    assert admin_user.has_permission("share", sample_files["private_file"]) is True

    # Admin has full administrative capabilities
    assert admin_user.has_permission("manage_users") is True
    assert admin_user.has_permission("assign_roles") is True
    assert admin_user.has_permission("view_audit_log") is True

    perms = admin_user.get_permissions()
    assert "manage_users" in perms
    assert "delete" in perms


def test_inactive_user_has_no_permissions(admin_user, sample_files):
    admin_user.is_active = False
    assert admin_user.has_permission("view", sample_files["private_file"]) is False
    assert admin_user.has_permission("delete", sample_files["private_file"]) is False
    assert admin_user.has_permission("manage_users") is False


def test_permission_matrix_generation():
    matrix = PermissionFactory.get_permission_matrix()
    assert "roles" in matrix
    assert "capabilities" in matrix
    assert len(matrix["capabilities"]) >= 10


def test_unapproved_user_has_no_permissions(viewer_user, sample_files):
    # Users with PENDING, REJECTED, or SUSPENDED have NO permissions
    viewer_user.status = "PENDING"
    assert viewer_user.has_permission("view", sample_files["shared_view_file"]) is False
    assert viewer_user.has_permission("download", sample_files["shared_view_file"]) is False

    viewer_user.status = "REJECTED"
    assert viewer_user.has_permission("view", sample_files["shared_view_file"]) is False

    viewer_user.status = "SUSPENDED"
    assert viewer_user.has_permission("view", sample_files["shared_view_file"]) is False


def test_permission_override_layering(sample_files):
    from core.roles import PermissionOverride

    # 1. Grant "upload" to a Viewer via PermissionOverride
    viewer = UserFactory.create_user(
        id=15,
        username="elevated_viewer",
        email="el_viewer@vaultshare.local",
        password_hash="hashed_pw",
        role_name="viewer",
        status="APPROVED",
        permission_override=PermissionOverride(granted={"upload"}),
    )
    # Default Viewer cannot upload, but override grants it:
    assert viewer.has_permission("upload") is True
    # Still cannot delete
    assert viewer.has_permission("delete", sample_files["shared_view_file"]) is False

    # 2. Revoke "share" from an Editor via PermissionOverride
    editor = UserFactory.create_user(
        id=20,
        username="restricted_editor",
        email="re_editor@vaultshare.local",
        password_hash="hashed_pw",
        role_name="editor",
        status="APPROVED",
        permission_override=PermissionOverride(revoked={"share"}),
    )
    # Default Editor can share own files, but override explicitly revokes it:
    assert editor.has_permission("share", sample_files["editor_file"]) is False
    # Editor can still upload and edit own file
    assert editor.has_permission("upload") is True
    assert editor.has_permission("edit", sample_files["editor_file"]) is True
