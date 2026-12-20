"""Transactional account administration for the canonical KDA identity."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models import (
    AccountRole,
    AccountStatus,
    AuditEvent,
    UserAccount,
    UserSession,
)
from app.rbac import can_change_user_role, valid_role_change_reason


class AccountManagementError(Exception):
    """Expected account-management rejection safe to map to an API response."""


def change_account_role(
    db: Session,
    *,
    actor_id: UUID,
    target_id: UUID,
    requested_role: AccountRole,
    reason: str,
    request_id: str | None = None,
) -> UserAccount:
    """Promote/demote an existing account, audit the decision, and revoke sessions.

    This function never creates accounts or credentials. API routes must first
    authenticate the actor and then call this service with the canonical IDs.
    """
    if not valid_role_change_reason(reason):
        raise AccountManagementError("A meaningful audit reason of 5–1000 characters is required.")

    with db.begin():
        actor = db.scalar(
            select(UserAccount).where(UserAccount.id == actor_id).with_for_update()
        )
        if actor is None:
            raise AccountManagementError("Acting account was not found.")
        if actor.status != AccountStatus.ACTIVE:
            raise AccountManagementError("Acting account is not active.")

        target = db.scalar(
            select(UserAccount).where(UserAccount.id == target_id).with_for_update()
        )
        if target is None:
            raise AccountManagementError("Target account was not found.")
        if target.status != AccountStatus.ACTIVE:
            raise AccountManagementError("Target account is not active.")
        if target.role == requested_role:
            raise AccountManagementError("Target account already has the requested role.")
        if not can_change_user_role(
            actor.id,
            actor.role,
            target.id,
            target.role,
            requested_role,
        ):
            raise AccountManagementError("The actor is not authorized to make this role change.")

        previous_role = target.role
        target.role = requested_role
        now = datetime.now(UTC)
        db.execute(
            update(UserSession)
            .where(
                UserSession.user_account_id == target.id,
                UserSession.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        db.add(
            AuditEvent(
                actor_type="USER_ACCOUNT",
                actor_id=str(actor.id),
                action="USER_ROLE_CHANGED",
                resource_type="USER_ACCOUNT",
                resource_id=str(target.id),
                request_id=request_id,
                event_metadata={
                    "previous_role": previous_role.value,
                    "new_role": requested_role.value,
                    "reason": reason.strip(),
                    "sessions_revoked": True,
                },
            )
        )
        db.flush()
    return target
