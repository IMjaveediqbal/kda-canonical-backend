from collections.abc import Generator
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.db import Base, get_db
from app.main import app
from app.models import AccountRole, AuditEvent, PasswordHashScheme, UserAccount, UserSession
from app.security import hash_password, hash_session_token


@pytest.fixture()
def client() -> Generator[TestClient, None, None]:
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    app.state._test_engine = engine

    def override_get_db() -> Generator[Session, None, None]:
        with Session(engine, expire_on_commit=False) as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)
    engine.dispose()


def create_account(
    client: TestClient,
    email: str,
    role: AccountRole,
) -> str:
    with Session(bind=client.app.state._test_engine) as db:
        account = UserAccount(
            email=email,
            display_name=email.split("@")[0],
            role=role,
            mfa_enabled=role in {AccountRole.ADMIN, AccountRole.SUPER_ADMIN},
            password_hash=hash_password("a-long-test-password-123"),
            password_hash_scheme=PasswordHashScheme.ARGON2ID,
        )
        db.add(account)
        db.commit()
        return str(account.id)


def login(client: TestClient, email: str, *, step_up: bool = True) -> str:
    response = client.post(
        "/api/v1/auth/login",
        json={"identifier": email, "password": "a-long-test-password-123"},
    )
    assert response.status_code == 200
    token = response.json()["access_token"]
    if step_up:
        with Session(bind=client.app.state._test_engine) as db:
            session = db.scalar(
                select(UserSession).where(
                    UserSession.token_hash == hash_session_token(token)
                )
            )
            assert session is not None
            session.mfa_authenticated_at = datetime.now(UTC)
            db.commit()
    return token


def test_admin_lists_accounts_only_after_recent_mfa(client: TestClient) -> None:
    create_account(client, "admin@example.com", AccountRole.ADMIN)
    create_account(client, "contributor@example.com", AccountRole.CONTRIBUTOR)
    token = login(client, "admin@example.com", step_up=False)
    headers = {"Authorization": f"Bearer {token}"}

    denied = client.get("/api/v1/admin/accounts", headers=headers)
    assert denied.status_code == 403
    assert denied.json()["detail"]["code"] == "mfa_step_up_required"

    with Session(bind=client.app.state._test_engine) as db:
        session = db.scalar(
            select(UserSession).where(UserSession.token_hash == hash_session_token(token))
        )
        assert session is not None
        session.mfa_authenticated_at = datetime.now(UTC)
        db.commit()

    allowed = client.get("/api/v1/admin/accounts?query=contributor", headers=headers)
    assert allowed.status_code == 200
    assert len(allowed.json()) == 1
    assert allowed.json()[0]["email"] == "contributor@example.com"
    assert "password_hash" not in allowed.json()[0]


def test_admin_promotes_contributor_and_revokes_target_sessions(client: TestClient) -> None:
    create_account(client, "admin@example.com", AccountRole.ADMIN)
    target_id = create_account(client, "target@example.com", AccountRole.CONTRIBUTOR)
    admin_token = login(client, "admin@example.com")
    target_token = login(client, "target@example.com", step_up=False)

    response = client.patch(
        f"/api/v1/admin/accounts/{target_id}/role",
        headers={
            "Authorization": f"Bearer {admin_token}",
            "X-Request-ID": "role-change-001",
        },
        json={"role": "VALIDATOR", "reason": "Promoted after review"},
    )
    assert response.status_code == 200
    assert response.json()["role"] == "VALIDATOR"

    revoked = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {target_token}"},
    )
    assert revoked.status_code == 401

    with Session(bind=client.app.state._test_engine) as db:
        event = db.scalar(
            select(AuditEvent).where(AuditEvent.action == "USER_ROLE_CHANGED")
        )
        assert event is not None
        assert event.request_id == "role-change-001"
        assert event.event_metadata["new_role"] == "VALIDATOR"


def test_admin_cannot_appoint_admin_or_change_own_role(client: TestClient) -> None:
    admin_id = create_account(client, "admin@example.com", AccountRole.ADMIN)
    target_id = create_account(client, "target@example.com", AccountRole.CONTRIBUTOR)
    token = login(client, "admin@example.com")
    headers = {"Authorization": f"Bearer {token}"}

    appoint_admin = client.patch(
        f"/api/v1/admin/accounts/{target_id}/role",
        headers=headers,
        json={"role": "ADMIN", "reason": "Promote to admin"},
    )
    assert appoint_admin.status_code == 403

    self_change = client.patch(
        f"/api/v1/admin/accounts/{admin_id}/role",
        headers=headers,
        json={"role": "VALIDATOR", "reason": "Change my own role"},
    )
    assert self_change.status_code == 403


def test_super_admin_can_appoint_admin_but_not_super_admin(client: TestClient) -> None:
    create_account(client, "root@example.com", AccountRole.SUPER_ADMIN)
    target_id = create_account(client, "target@example.com", AccountRole.CONTRIBUTOR)
    token = login(client, "root@example.com")
    headers = {"Authorization": f"Bearer {token}"}

    appoint_admin = client.patch(
        f"/api/v1/admin/accounts/{target_id}/role",
        headers=headers,
        json={"role": "ADMIN", "reason": "Approved operational admin"},
    )
    assert appoint_admin.status_code == 200
    assert appoint_admin.json()["role"] == "ADMIN"

    target_id_2 = create_account(client, "target2@example.com", AccountRole.CONTRIBUTOR)
    appoint_root = client.patch(
        f"/api/v1/admin/accounts/{target_id_2}/role",
        headers=headers,
        json={"role": "SUPER_ADMIN", "reason": "Attempt root escalation"},
    )
    assert appoint_root.status_code == 403


def test_contributor_cannot_list_or_promote_accounts(client: TestClient) -> None:
    contributor_id = create_account(client, "contributor@example.com", AccountRole.CONTRIBUTOR)
    token = login(client, "contributor@example.com", step_up=False)
    headers = {"Authorization": f"Bearer {token}"}

    listing = client.get("/api/v1/admin/accounts", headers=headers)
    assert listing.status_code == 403

    response = client.patch(
        f"/api/v1/admin/accounts/{contributor_id}/role",
        headers=headers,
        json={"role": "VALIDATOR", "reason": "Attempt self promotion"},
    )
    assert response.status_code == 403


def test_role_change_reason_is_required(client: TestClient) -> None:
    create_account(client, "admin@example.com", AccountRole.ADMIN)
    target_id = create_account(client, "target@example.com", AccountRole.CONTRIBUTOR)
    token = login(client, "admin@example.com")
    response = client.patch(
        f"/api/v1/admin/accounts/{target_id}/role",
        headers={"Authorization": f"Bearer {token}"},
        json={"role": "EXPERT", "reason": "bad"},
    )
    assert response.status_code == 422
