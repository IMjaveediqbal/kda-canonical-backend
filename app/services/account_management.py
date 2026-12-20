"""Transactional account administration for the canonical KDA identity."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import AccountRole, AccountStatus, AuditEvent, IdentityProviderLink, PasswordHashScheme, UserAccount, UserSession
from app.rbac import can_change_user_role, valid_role_change_reason


class AccountManagementError(Exception):
    """Expected account-management rejection safe to map to an API response."""


def change_account_role(
    db: Session,
    *,
    actor_id: UUID,
    target_id: UUID,
    actor_session_id: UUID,
    requested_role: AccountRole,
    reason: str,
    request_id: str | None = None,
) -> UserAccount:
    """Promote/demote an existing account, audit the decision, and revoke sessions.

    This function never creates accounts or credentials. API routes must first
    authenticate the actor and call this service with canonical account/session IDs.
    """
    if not valid_role_change_reason(reason):
        raise AccountManagementError("A meaningful audit reason of 5–1000 characters is required.")

    try:
        actor = db.scalar(
            select(UserAccount).where(UserAccount.id == actor_id).with_for_update()
        )
        if actor is None:
            raise AccountManagementError("Acting account was not found.")
        if actor.status != AccountStatus.ACTIVE:
            raise AccountManagementError("Acting account is not active.")

        now = datetime.now(UTC)
        if actor.role in {AccountRole.ADMIN, AccountRole.SUPER_ADMIN}:
            if not actor.mfa_enabled:
                raise AccountManagementError("MFA must be enabled for privileged role changes.")
            actor_session = db.scalar(
                select(UserSession)
                .where(
                    UserSession.id == actor_session_id,
                    UserSession.user_account_id == actor.id,
                    UserSession.revoked_at.is_(None),
                    UserSession.expires_at > now,
                )
                .with_for_update()
            )
            mfa_authenticated_at = (
                actor_session.mfa_authenticated_at if actor_session is not None else None
            )
            if mfa_authenticated_at is not None and mfa_authenticated_at.tzinfo is None:
                # SQLite test databases drop timezone metadata; production PostgreSQL
                # timestamptz values are timezone-aware.
                mfa_authenticated_at = mfa_authenticated_at.replace(tzinfo=UTC)
            if (
                mfa_authenticated_at is None
                or mfa_authenticated_at < now - timedelta(minutes=10)
            ):
                raise AccountManagementError("Recent MFA step-up is required.")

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
        db.commit()
        return target
    except Exception:  # noqa: BLE001 - roll back every failed transaction before propagating.
        db.rollback()
        raise


def register_contributor_account(
    db: Session,
    *,
    email: str,
    display_name: str,
    password_hash: str | None = None,
    password_hash_scheme: PasswordHashScheme | None = None,
    username: str | None = None,
    email_verified_at: datetime | None = None,
    identity_link: dict[str, str] | None = None,
) -> UserAccount:
    """Create a public account at Level 0 with CONTRIBUTOR role only.

    The caller supplies a password hash, never a raw password. A verified
    external identity may be attached during a controlled token-verification
    flow. This API deliberately accepts no role or contributor-level argument.
    """
    normalized_email = email.strip().lower()
    normalized_username = username.strip().lower() if username and username.strip() else None
    clean_name = display_name.strip()
    if not normalized_email or len(normalized_email) > 320:
        raise AccountManagementError("A valid email address is required.")
    if not 2 <= len(clean_name) <= 160:
        raise AccountManagementError("Display name must be 2–160 characters.")
    if password_hash is not None and password_hash_scheme is None:
        raise AccountManagementError("Password hash scheme is required.")
    if password_hash is None and password_hash_scheme is not None:
        raise AccountManagementError("Password hash scheme cannot exist without a password hash.")
    if identity_link is not None and not all(
        identity_link.get(key, "").strip()
        for key in ("provider", "issuer", "provider_subject", "verification_method")
    ):
        raise AccountManagementError("External identity link is incomplete.")

    try:
        duplicate = db.scalar(
            select(UserAccount.id).where(
                func.lower(UserAccount.email) == normalized_email
            )
        )
        if duplicate is not None:
            raise AccountManagementError("Email address is already registered.")
        if normalized_username is not None:
            duplicate_username = db.scalar(
                select(UserAccount.id).where(
                    func.lower(UserAccount.username) == normalized_username
                )
            )
            if duplicate_username is not None:
                raise AccountManagementError("Username is already registered.")

        account = UserAccount(
            email=normalized_email,
            username=normalized_username,
            display_name=clean_name,
            password_hash=password_hash,
            password_hash_scheme=password_hash_scheme,
            role=AccountRole.CONTRIBUTOR,
            contributor_level=0,
            status=AccountStatus.ACTIVE,
            email_verified_at=email_verified_at,
        )
        db.add(account)
        db.flush()
        if identity_link is not None:
            db.add(
                IdentityProviderLink(
                    user_account_id=account.id,
                    provider=identity_link["provider"].strip(),
                    issuer=identity_link["issuer"].strip(),
                    provider_subject=identity_link["provider_subject"].strip(),
                    verification_method=identity_link["verification_method"].strip(),
                    provenance={"source": "public_registration"},
                )
            )
        db.add(
            AuditEvent(
                actor_type="SYSTEM",
                action="USER_ACCOUNT_REGISTERED",
                resource_type="USER_ACCOUNT",
                resource_id=str(account.id),
                event_metadata={"role": AccountRole.CONTRIBUTOR.value, "contributor_level": 0},
            )
        )
        db.commit()
        return account
    except IntegrityError as exc:
        db.rollback()
        raise AccountManagementError("Email, username, or identity is already registered.") from exc
    except Exception:  # noqa: BLE001 - roll back every failed registration before propagating.
        db.rollback()
        raise
