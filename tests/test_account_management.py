from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.db import Base
from app.models import (
    AccountRole,
    AccountStatus,
    AuditEvent,
    PasswordHashScheme,
    UserAccount,
    UserSession,
)
from app.services.account_management import (
    AccountManagementError,
    change_account_role,
    register_contributor_account,
)


@pytest.fixture()
def db_session():
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session
    Base.metadata.drop_all(engine)
    engine.dispose()


def add_account(db: Session, role: AccountRole, status: AccountStatus = AccountStatus.ACTIVE) -> UserAccount:
    account = UserAccount(
        role=role,
        status=status,
        display_name=role.value,
        mfa_enabled=role in {AccountRole.ADMIN, AccountRole.SUPER_ADMIN},
    )
    db.add(account)
    db.flush()
    return account


def add_mfa_session(db: Session, account: UserAccount, token_char: str) -> UserSession:
    now = datetime.now(UTC)
    session = UserSession(
        user_account_id=account.id,
        token_hash=token_char * 64,
        expires_at=now + timedelta(hours=1),
        mfa_authenticated_at=now,
        auth_strength="PASSWORD+MFA",
    )
    db.add(session)
    db.flush()
    return session


def test_admin_promotes_existing_contributor_and_revokes_sessions(db_session: Session) -> None:
    actor = add_account(db_session, AccountRole.ADMIN)
    target = add_account(db_session, AccountRole.CONTRIBUTOR)
    actor_session = add_mfa_session(db_session, actor, "b")
    target_session = UserSession(
        user_account_id=target.id,
        token_hash="a" * 64,
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    db_session.add(target_session)
    db_session.commit()

    updated = change_account_role(
        db_session,
        actor_id=actor.id,
        target_id=target.id,
        actor_session_id=actor_session.id,
        requested_role=AccountRole.VALIDATOR,
        reason="Promoted after quality review",
        request_id="req-123",
    )

    assert updated.role == AccountRole.VALIDATOR
    assert db_session.get(UserSession, target_session.id).revoked_at is not None
    event = db_session.scalar(select(AuditEvent).where(AuditEvent.action == "USER_ROLE_CHANGED"))
    assert event is not None
    assert event.actor_id == str(actor.id)
    assert event.resource_id == str(target.id)
    assert event.event_metadata["previous_role"] == "CONTRIBUTOR"
    assert event.event_metadata["new_role"] == "VALIDATOR"
    assert event.event_metadata["reason"] == "Promoted after quality review"


def test_only_super_admin_can_appoint_admin(db_session: Session) -> None:
    admin = add_account(db_session, AccountRole.ADMIN)
    super_admin = add_account(db_session, AccountRole.SUPER_ADMIN)
    target = add_account(db_session, AccountRole.CONTRIBUTOR)
    admin_session = add_mfa_session(db_session, admin, "c")
    super_session = add_mfa_session(db_session, super_admin, "d")
    db_session.commit()

    with pytest.raises(AccountManagementError):
        change_account_role(
            db_session,
            actor_id=admin.id,
            target_id=target.id,
            actor_session_id=admin_session.id,
            requested_role=AccountRole.ADMIN,
            reason="Approved administrator",
        )

    updated = change_account_role(
        db_session,
        actor_id=super_admin.id,
        target_id=target.id,
        actor_session_id=super_session.id,
        requested_role=AccountRole.ADMIN,
        reason="Approved administrator",
    )
    assert updated.role == AccountRole.ADMIN


def test_self_promotion_and_super_admin_grant_are_denied(db_session: Session) -> None:
    super_admin = add_account(db_session, AccountRole.SUPER_ADMIN)
    contributor = add_account(db_session, AccountRole.CONTRIBUTOR)
    super_session = add_mfa_session(db_session, super_admin, "e")
    db_session.commit()

    with pytest.raises(AccountManagementError):
        change_account_role(
            db_session,
            actor_id=contributor.id,
            target_id=contributor.id,
            actor_session_id=super_session.id,
            requested_role=AccountRole.ADMIN,
            reason="Self promotion attempt",
        )

    with pytest.raises(AccountManagementError):
        change_account_role(
            db_session,
            actor_id=super_admin.id,
            target_id=contributor.id,
            actor_session_id=super_session.id,
            requested_role=AccountRole.SUPER_ADMIN,
            reason="Attempted root grant",
        )


def test_role_change_requires_reason_and_active_accounts(db_session: Session) -> None:
    admin = add_account(db_session, AccountRole.ADMIN)
    target = add_account(db_session, AccountRole.CONTRIBUTOR)
    suspended = add_account(db_session, AccountRole.CONTRIBUTOR, AccountStatus.SUSPENDED)
    admin_session = add_mfa_session(db_session, admin, "f")
    db_session.commit()

    with pytest.raises(AccountManagementError):
        change_account_role(
            db_session,
            actor_id=admin.id,
            target_id=target.id,
            actor_session_id=admin_session.id,
            requested_role=AccountRole.EXPERT,
            reason="no",
        )

    with pytest.raises(AccountManagementError):
        change_account_role(
            db_session,
            actor_id=admin.id,
            target_id=suspended.id,
            actor_session_id=admin_session.id,
            requested_role=AccountRole.EXPERT,
            reason="Promoted after quality review",
        )


def test_privileged_role_change_requires_recent_mfa_step_up(db_session: Session) -> None:
    admin = add_account(db_session, AccountRole.ADMIN)
    target = add_account(db_session, AccountRole.CONTRIBUTOR)
    admin.mfa_enabled = False
    db_session.commit()

    with pytest.raises(AccountManagementError):
        change_account_role(
            db_session,
            actor_id=admin.id,
            target_id=target.id,
            actor_session_id=uuid4(),
            requested_role=AccountRole.VALIDATOR,
            reason="Promoted after quality review",
        )

    admin.mfa_enabled = True
    stale_session = UserSession(
        user_account_id=admin.id,
        token_hash="z" * 64,
        expires_at=datetime.now(UTC) + timedelta(hours=1),
        mfa_authenticated_at=datetime.now(UTC) - timedelta(minutes=11),
    )
    db_session.add(stale_session)
    db_session.commit()

    with pytest.raises(AccountManagementError):
        change_account_role(
            db_session,
            actor_id=admin.id,
            target_id=target.id,
            actor_session_id=stale_session.id,
            requested_role=AccountRole.VALIDATOR,
            reason="Promoted after quality review",
        )


def test_public_registration_always_creates_contributor_level_zero(db_session: Session) -> None:
    account = register_contributor_account(
        db_session,
        email="New.User@Example.test",
        username="NewUser",
        display_name="New Contributor",
        password_hash="$2b$12$examplehash",
        password_hash_scheme=PasswordHashScheme.BCRYPT,
        identity_link={
            "provider": "firebase",
            "issuer": "https://securetoken.google.com/kda-project",
            "provider_subject": "firebase-uid-123",
            "verification_method": "verified_id_token",
        },
    )

    assert account.email == "new.user@example.test"
    assert account.username == "newuser"
    assert account.role == AccountRole.CONTRIBUTOR
    assert account.contributor_level == 0
    assert account.password_hash_scheme == PasswordHashScheme.BCRYPT
    assert len(account.identity_links) == 1
    event = db_session.scalar(
        select(AuditEvent).where(AuditEvent.action == "USER_ACCOUNT_REGISTERED")
    )
    assert event is not None
    assert event.event_metadata == {"role": "CONTRIBUTOR", "contributor_level": 0}


def test_public_registration_rejects_duplicate_email_and_missing_hash_scheme(db_session: Session) -> None:
    register_contributor_account(
        db_session,
        email="duplicate@example.test",
        display_name="First User",
    )
    with pytest.raises(AccountManagementError):
        register_contributor_account(
            db_session,
            email="DUPLICATE@example.test",
            display_name="Second User",
        )
    with pytest.raises(AccountManagementError):
        register_contributor_account(
            db_session,
            email="hash@example.test",
            display_name="Hash User",
            password_hash="not-a-real-hash",
        )
