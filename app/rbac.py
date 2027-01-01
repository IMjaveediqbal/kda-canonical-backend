"""Canonical backend RBAC policy.

This module is the policy source for API authorization. It contains no
request/session parsing; route dependencies must resolve the authenticated
canonical account and call these helpers for every protected operation.
"""

from __future__ import annotations

from enum import Enum

from app.models import AccountRole


class Permission(str, Enum):
    ACCESS_ADMIN_PANEL = "ACCESS_ADMIN_PANEL"
    CONTRIBUTE = "CONTRIBUTE"
    VALIDATE = "VALIDATE"
    EXPERT_VERIFY = "EXPERT_VERIFY"
    RESEARCH_ACCESS = "RESEARCH_ACCESS"
    MODERATE = "MODERATE"
    MANAGE_METADATA = "MANAGE_METADATA"
    VIEW_AUDIT_LOGS = "VIEW_AUDIT_LOGS"
    MANAGE_USERS = "MANAGE_USERS"
    MANAGE_DATASET = "MANAGE_DATASET"
    RELEASE_DATASET = "RELEASE_DATASET"
    MANAGE_API_KEYS = "MANAGE_API_KEYS"
    MANAGE_SYSTEM = "MANAGE_SYSTEM"


ROLE_PERMISSIONS: dict[AccountRole, frozenset[Permission]] = {
    AccountRole.VISITOR: frozenset(),
    AccountRole.CONTRIBUTOR: frozenset({Permission.CONTRIBUTE}),
    AccountRole.VALIDATOR: frozenset({Permission.CONTRIBUTE, Permission.VALIDATE}),
    AccountRole.EXPERT: frozenset({
        Permission.CONTRIBUTE,
        Permission.VALIDATE,
        Permission.EXPERT_VERIFY,
    }),
    AccountRole.RESEARCHER: frozenset({
        Permission.CONTRIBUTE,
        Permission.RESEARCH_ACCESS,
        Permission.MANAGE_API_KEYS,
    }),
    AccountRole.MODERATOR: frozenset({Permission.CONTRIBUTE, Permission.MODERATE}),
    AccountRole.DATA_STEWARD: frozenset({Permission.MANAGE_METADATA}),
    AccountRole.AUDITOR: frozenset({Permission.VIEW_AUDIT_LOGS}),
    AccountRole.ADMIN: frozenset({
        Permission.ACCESS_ADMIN_PANEL,
        Permission.CONTRIBUTE,
        Permission.VALIDATE,
        Permission.EXPERT_VERIFY,
        Permission.RESEARCH_ACCESS,
        Permission.MODERATE,
        Permission.MANAGE_METADATA,
        Permission.VIEW_AUDIT_LOGS,
        Permission.MANAGE_USERS,
        Permission.MANAGE_DATASET,
        Permission.RELEASE_DATASET,
        Permission.MANAGE_API_KEYS,
    }),
    AccountRole.SUPER_ADMIN: frozenset(Permission),
}


def parse_role(value: AccountRole | str | None) -> AccountRole | None:
    if isinstance(value, AccountRole):
        return value
    if not isinstance(value, str):
        return None
    try:
        return AccountRole(value.strip().upper())
    except ValueError:
        return None


def has_permission(
    role: AccountRole | str | None,
    permission: Permission | str,
) -> bool:
    parsed_role = parse_role(role)
    if parsed_role is None:
        return False
    try:
        parsed_permission = permission if isinstance(permission, Permission) else Permission(permission)
    except ValueError:
        return False
    return parsed_permission in ROLE_PERMISSIONS[parsed_role]


def can_assign_role(
    actor_role: AccountRole | str | None,
    current_target_role: AccountRole | str | None,
    requested_role: AccountRole | str | None,
) -> bool:
    """Return whether the actor may assign requested_role to the target.

    SUPER_ADMIN is bootstrap-only: ordinary role assignment can never create,
    replace, or modify a SUPER_ADMIN account.
    """
    actor = parse_role(actor_role)
    current = parse_role(current_target_role)
    requested = parse_role(requested_role)
    if actor not in {AccountRole.ADMIN, AccountRole.SUPER_ADMIN}:
        return False
    if requested in {None, AccountRole.VISITOR, AccountRole.SUPER_ADMIN}:
        return False
    if current == AccountRole.SUPER_ADMIN:
        return False
    if actor == AccountRole.SUPER_ADMIN:
        return True
    return (
        current not in {AccountRole.ADMIN, AccountRole.SUPER_ADMIN}
        and requested != AccountRole.ADMIN
    )


def can_change_user_role(
    actor_id: object,
    actor_role: AccountRole | str | None,
    target_id: object,
    current_target_role: AccountRole | str | None,
    requested_role: AccountRole | str | None,
) -> bool:
    """Deny self-promotion and delegate all other checks to the role policy."""
    if actor_id == target_id:
        return False
    return can_assign_role(actor_role, current_target_role, requested_role)


def valid_role_change_reason(reason: str | None) -> bool:
    """Role changes require a meaningful, bounded audit reason."""
    return isinstance(reason, str) and 5 <= len(reason.strip()) <= 1000
