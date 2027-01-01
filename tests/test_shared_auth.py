from collections.abc import Generator
from datetime import UTC, datetime

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.api.v1 import shared_auth
from app.core.config import Settings
from app.db import Base, get_db
from app.main import app
from app.models import AccountRole, PasswordHashScheme, UserAccount, UserSession
from app.security import hash_password, hash_session_token
from app.services import mfa as mfa_service


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch) -> Generator[TestClient, None, None]:
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)

    def override_get_db() -> Generator[Session, None, None]:
        with Session(engine, expire_on_commit=False) as db:
            yield db

    app.state._test_engine = engine
    app.dependency_overrides[get_db] = override_get_db
    monkeypatch.setattr(shared_auth, "record_failed_login", lambda db, identifier: None)
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)
    engine.dispose()


def test_public_signup_ignores_client_role_and_starts_at_contributor(client: TestClient) -> None:
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": "New.User@example.com",
            "username": "NewUser",
            "display_name": "New Contributor",
            "password": "a-long-test-password-123",
            "role": "SUPER_ADMIN",
            "contributor_level": 99,
        },
    )
    assert response.status_code == 201
    body = response.json()
    assert body["email"] == "new.user@example.com"
    assert body["username"] == "newuser"
    assert body["role"] == "CONTRIBUTOR"
    assert body["contributor_level"] == 0
    assert "password_hash" not in body
    assert "access_token" not in body


def test_same_account_logs_in_by_email_or_username_and_can_logout(client: TestClient) -> None:
    registered = client.post(
        "/api/v1/auth/register",
        json={
            "email": "same@example.com",
            "username": "sameuser",
            "display_name": "Same User",
            "password": "a-long-test-password-123",
        },
    )
    assert registered.status_code == 201

    login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "SAMEUSER", "password": "a-long-test-password-123"},
    )
    assert login.status_code == 200
    session = login.json()
    assert session["account"]["id"] == registered.json()["id"]
    assert session["account"]["role"] == "CONTRIBUTOR"
    assert "CONTRIBUTE" in session["permissions"]
    token = session["access_token"]

    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["account"]["id"] == registered.json()["id"]
    assert "access_token" not in me.json()

    logout = client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert logout.status_code == 204
    denied = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert denied.status_code == 401


def test_login_by_email_is_case_insensitive(client: TestClient) -> None:
    client.post(
        "/api/v1/auth/register",
        json={
            "email": "email@example.com",
            "display_name": "Email User",
            "password": "a-long-test-password-123",
        },
    )
    response = client.post(
        "/api/v1/auth/login",
        json={"identifier": "EMAIL@EXAMPLE.COM", "password": "a-long-test-password-123"},
    )
    assert response.status_code == 200


def test_legacy_bcrypt_password_is_upgraded_after_successful_login(client: TestClient) -> None:
    import bcrypt

    with Session(bind=client.app.state._test_engine) as db:
        account = UserAccount(
            email="legacy@example.com",
            display_name="Legacy User",
            role=AccountRole.CONTRIBUTOR,
            password_hash=bcrypt.hashpw(
                b"a-long-test-password-123", bcrypt.gensalt()
            ).decode("utf-8"),
            password_hash_scheme=PasswordHashScheme.BCRYPT,
        )
        db.add(account)
        db.commit()
        account_id = account.id

    response = client.post(
        "/api/v1/auth/login",
        json={"identifier": "legacy@example.com", "password": "a-long-test-password-123"},
    )
    assert response.status_code == 200
    with Session(bind=client.app.state._test_engine) as db:
        upgraded = db.get(UserAccount, account_id)
        assert upgraded.password_hash_scheme == PasswordHashScheme.ARGON2ID
        assert upgraded.password_hash.startswith("$argon2")
        assert db.scalar(
            select(UserSession).where(
                UserSession.token_hash == hash_session_token(response.json()["access_token"])
            )
        ) is not None


def test_expired_or_unknown_bearer_tokens_are_denied(client: TestClient) -> None:
    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer definitely-not-a-real-token"},
    )
    assert response.status_code == 401


def test_admin_uses_same_login_but_gets_no_admin_permissions_before_mfa(client: TestClient) -> None:
    with Session(bind=client.app.state._test_engine) as db:
        account = UserAccount(
            email="admin@example.com",
            display_name="Operational Admin",
            role=AccountRole.ADMIN,
            mfa_enabled=True,
            password_hash=hash_password("a-long-test-password-123"),
            password_hash_scheme=PasswordHashScheme.ARGON2ID,
        )
        db.add(account)
        db.commit()
        account_id = account.id

    login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "admin@example.com", "password": "a-long-test-password-123"},
    )
    assert login.status_code == 200
    assert login.json()["account"]["id"] == str(account_id)
    assert login.json()["permissions"] == ["CONTRIBUTE"]

    profile = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {login.json()['access_token']}"},
    )
    assert profile.status_code == 200
    assert profile.json()["permissions"] == ["CONTRIBUTE"]


def _create_admin_login(client: TestClient) -> tuple[str, str]:
    with Session(bind=client.app.state._test_engine) as db:
        account = UserAccount(
            email="mfa-admin@example.com",
            display_name="MFA Admin",
            role=AccountRole.ADMIN,
            mfa_enabled=False,
            password_hash=hash_password("a-long-test-password-123"),
            password_hash_scheme=PasswordHashScheme.ARGON2ID,
        )
        db.add(account)
        db.commit()
        account_id = str(account.id)
    response = client.post(
        "/api/v1/auth/login",
        json={"identifier": "mfa-admin@example.com", "password": "a-long-test-password-123"},
    )
    assert response.status_code == 200
    assert response.json()["account"]["id"] == account_id
    return account_id, response.json()["access_token"]


def test_totp_enrollment_encrypts_secret_and_unlocks_admin_after_step_up(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = Fernet.generate_key().decode("ascii")
    monkeypatch.setattr(mfa_service, "get_settings", lambda: Settings(mfa_encryption_key=key))
    _account_id, token = _create_admin_login(client)
    headers = {"Authorization": f"Bearer {token}"}

    enrollment = client.post("/api/v1/auth/mfa/enroll", headers=headers)
    assert enrollment.status_code == 200
    secret = enrollment.json()["secret"]
    assert enrollment.json()["expires_in_seconds"] == 600

    with Session(bind=client.app.state._test_engine) as db:
        stored = db.scalar(select(UserAccount).where(UserAccount.email == "mfa-admin@example.com"))
        assert stored.mfa_secret_encrypted is None
        assert stored.mfa_pending_secret_encrypted != secret
        decrypted = Fernet(key.encode("ascii")).decrypt(
            stored.mfa_pending_secret_encrypted.encode("ascii")
        ).decode("utf-8")
        assert decrypted == secret

    verification = client.post(
        "/api/v1/auth/mfa/verify-enrollment",
        headers=headers,
        json={"code": pyotp.TOTP(secret).now()},
    )
    assert verification.status_code == 200
    recovery_codes = verification.json()["recovery_codes"]
    assert len(recovery_codes) == 10

    next_counter = int(datetime.now(UTC).timestamp()) // 30 + 1
    next_code = pyotp.TOTP(secret).at(next_counter * 30)
    step_up = client.post(
        "/api/v1/auth/mfa/step-up",
        headers=headers,
        json={"code": next_code},
    )
    assert step_up.status_code == 200
    assert step_up.json()["auth_strength"] == "PASSWORD+TOTP"

    profile = client.get("/api/v1/auth/me", headers=headers)
    assert "ACCESS_ADMIN_PANEL" in profile.json()["permissions"]
    assert "MANAGE_USERS" in profile.json()["permissions"]

    second_login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "mfa-admin@example.com", "password": "a-long-test-password-123"},
    )
    replay = client.post(
        "/api/v1/auth/mfa/step-up",
        headers={"Authorization": f"Bearer {second_login.json()['access_token']}"},
        json={"code": next_code},
    )
    assert replay.status_code == 400


def test_recovery_code_is_single_use(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = Fernet.generate_key().decode("ascii")
    monkeypatch.setattr(mfa_service, "get_settings", lambda: Settings(mfa_encryption_key=key))
    _account_id, token = _create_admin_login(client)
    headers = {"Authorization": f"Bearer {token}"}

    enrollment = client.post("/api/v1/auth/mfa/enroll", headers=headers)
    secret = enrollment.json()["secret"]
    verification = client.post(
        "/api/v1/auth/mfa/verify-enrollment",
        headers=headers,
        json={"code": pyotp.TOTP(secret).now()},
    )
    recovery_code = verification.json()["recovery_codes"][0]

    first_step_up = client.post(
        "/api/v1/auth/mfa/step-up",
        headers=headers,
        json={"code": recovery_code},
    )
    assert first_step_up.status_code == 200
    assert first_step_up.json()["auth_strength"] == "PASSWORD+RECOVERY_CODE"

    second_login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "mfa-admin@example.com", "password": "a-long-test-password-123"},
    )
    second_headers = {"Authorization": f"Bearer {second_login.json()['access_token']}"}
    reused = client.post(
        "/api/v1/auth/mfa/step-up",
        headers=second_headers,
        json={"code": recovery_code},
    )
    assert reused.status_code == 400


def test_failed_mfa_enrollment_attempts_cannot_be_reset_by_restarting(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = Fernet.generate_key().decode("ascii")
    monkeypatch.setattr(mfa_service, "get_settings", lambda: Settings(mfa_encryption_key=key))
    _account_id, token = _create_admin_login(client)
    headers = {"Authorization": f"Bearer {token}"}
    enrollment = client.post("/api/v1/auth/mfa/enroll", headers=headers)
    secret = enrollment.json()["secret"]

    for _ in range(5):
        failed = client.post(
            "/api/v1/auth/mfa/verify-enrollment",
            headers=headers,
            json={"code": "invalid-code"},
        )
        assert failed.status_code == 400

    locked = client.post(
        "/api/v1/auth/mfa/verify-enrollment",
        headers=headers,
        json={"code": pyotp.TOTP(secret).now()},
    )
    assert locked.status_code == 400
    restart = client.post("/api/v1/auth/mfa/enroll", headers=headers)
    assert restart.status_code == 400

    with Session(bind=client.app.state._test_engine) as db:
        account = db.scalar(select(UserAccount).where(UserAccount.email == "mfa-admin@example.com"))
        assert account.mfa_failed_attempts == 5
        assert account.mfa_locked_until is not None
