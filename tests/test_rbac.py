from app.models import AccountRole
from app.rbac import (
    Permission,
    can_assign_role,
    can_change_user_role,
    has_permission,
    parse_role,
    valid_role_change_reason,
)


def test_public_contributor_permissions_are_minimal() -> None:
    assert has_permission(AccountRole.CONTRIBUTOR, Permission.CONTRIBUTE)
    assert not has_permission(AccountRole.CONTRIBUTOR, Permission.VALIDATE)
    assert not has_permission(AccountRole.CONTRIBUTOR, Permission.ACCESS_ADMIN_PANEL)
    assert not has_permission(AccountRole.CONTRIBUTOR, Permission.MANAGE_USERS)


def test_operational_roles_match_permission_matrix() -> None:
    assert has_permission(AccountRole.VALIDATOR, Permission.VALIDATE)
    assert not has_permission(AccountRole.VALIDATOR, Permission.EXPERT_VERIFY)

    assert has_permission(AccountRole.EXPERT, Permission.EXPERT_VERIFY)
    assert not has_permission(AccountRole.EXPERT, Permission.RESEARCH_ACCESS)

    assert has_permission(AccountRole.RESEARCHER, Permission.RESEARCH_ACCESS)
    assert has_permission(AccountRole.RESEARCHER, Permission.MANAGE_API_KEYS)
    assert not has_permission(AccountRole.RESEARCHER, Permission.VALIDATE)

    assert has_permission(AccountRole.MODERATOR, Permission.MODERATE)
    assert has_permission(AccountRole.DATA_STEWARD, Permission.MANAGE_METADATA)
    assert not has_permission(AccountRole.DATA_STEWARD, Permission.EXPERT_VERIFY)
    assert has_permission(AccountRole.AUDITOR, Permission.VIEW_AUDIT_LOGS)
    assert not has_permission(AccountRole.AUDITOR, Permission.MANAGE_DATASET)


def test_admin_and_super_admin_permissions() -> None:
    for permission in (
        Permission.ACCESS_ADMIN_PANEL,
        Permission.MANAGE_USERS,
        Permission.MANAGE_DATASET,
        Permission.RELEASE_DATASET,
        Permission.VIEW_AUDIT_LOGS,
    ):
        assert has_permission(AccountRole.ADMIN, permission)
        assert has_permission(AccountRole.SUPER_ADMIN, permission)
    assert not has_permission(AccountRole.ADMIN, Permission.MANAGE_SYSTEM)
    assert has_permission(AccountRole.SUPER_ADMIN, Permission.MANAGE_SYSTEM)


def test_unknown_or_missing_roles_fail_closed() -> None:
    assert parse_role("NOT_A_ROLE") is None
    assert not has_permission("NOT_A_ROLE", Permission.ACCESS_ADMIN_PANEL)
    assert not has_permission(None, Permission.CONTRIBUTE)


def test_admin_can_assign_operational_roles_only() -> None:
    for role in (
        AccountRole.CONTRIBUTOR,
        AccountRole.VALIDATOR,
        AccountRole.EXPERT,
        AccountRole.RESEARCHER,
        AccountRole.MODERATOR,
        AccountRole.DATA_STEWARD,
        AccountRole.AUDITOR,
    ):
        assert can_assign_role(AccountRole.ADMIN, AccountRole.CONTRIBUTOR, role)
    assert not can_assign_role(AccountRole.ADMIN, AccountRole.CONTRIBUTOR, AccountRole.ADMIN)
    assert not can_assign_role(AccountRole.ADMIN, AccountRole.CONTRIBUTOR, AccountRole.SUPER_ADMIN)
    assert not can_assign_role(AccountRole.ADMIN, AccountRole.ADMIN, AccountRole.CONTRIBUTOR)
    assert not can_assign_role(AccountRole.ADMIN, AccountRole.SUPER_ADMIN, AccountRole.CONTRIBUTOR)


def test_super_admin_can_appoint_admin_but_never_grant_super_admin() -> None:
    assert can_assign_role(AccountRole.SUPER_ADMIN, AccountRole.CONTRIBUTOR, AccountRole.ADMIN)
    assert not can_assign_role(AccountRole.SUPER_ADMIN, AccountRole.CONTRIBUTOR, AccountRole.SUPER_ADMIN)
    assert not can_assign_role(AccountRole.SUPER_ADMIN, AccountRole.SUPER_ADMIN, AccountRole.ADMIN)
    assert not can_assign_role(AccountRole.CONTRIBUTOR, AccountRole.CONTRIBUTOR, AccountRole.EXPERT)


def test_self_role_change_is_always_denied() -> None:
    assert not can_change_user_role(
        "same-user",
        AccountRole.SUPER_ADMIN,
        "same-user",
        AccountRole.CONTRIBUTOR,
        AccountRole.ADMIN,
    )
    assert can_change_user_role(
        "admin-user",
        AccountRole.ADMIN,
        "contributor-user",
        AccountRole.CONTRIBUTOR,
        AccountRole.EXPERT,
    )


def test_role_change_requires_a_meaningful_audit_reason() -> None:
    assert not valid_role_change_reason(None)
    assert not valid_role_change_reason("  ")
    assert not valid_role_change_reason("ok")
    assert valid_role_change_reason("Promoted after review")
    assert not valid_role_change_reason("x" * 1001)
