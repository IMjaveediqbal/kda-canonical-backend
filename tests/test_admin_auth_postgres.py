"""Admin sign-in end to end on PostgreSQL: sessions, revocation and the login rate limit.

The rate limiter uses PostgreSQL's INSERT ... ON CONFLICT, and session checks compare
timezone-aware timestamps read back from the database, so these paths need the real engine.
"""

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.v1 import admin_auth
from app.core.config import Settings
from app.models import AdminLoginRateLimit, AdminRole, AdminSession, AdminUser
from app.security import create_session_token, hash_password, hash_session_token
from app.security_rate_limit import MAX_FAILED_ATTEMPTS

EMAIL = "admin@example.org"
PASSWORD = "a-long-admin-password-2027"


@pytest.fixture()
def admin(db: Session) -> AdminUser:
    user = AdminUser(
        email=EMAIL,
        display_name="Test Admin",
        password_hash=hash_password(PASSWORD),
        role=AdminRole.ADMIN,
        is_active=True,
    )
    db.add(user)
    db.commit()
    return user


def login(api: TestClient, password: str = PASSWORD, email: str = EMAIL):
    return api.post("/api/v1/admin/auth/login", json={"email": email, "password": password})


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_readiness_reaches_the_database(api: TestClient) -> None:
    response = api.get("/api/v1/health/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "database": "reachable"}


def test_login_me_logout_lifecycle(api: TestClient, admin: AdminUser, db: Session) -> None:
    response = login(api, email=EMAIL.upper())
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store, private"
    token = response.json()["access_token"]
    stored = db.scalar(select(AdminSession).where(AdminSession.admin_user_id == admin.id))
    assert stored is not None
    assert stored.token_hash == hash_session_token(token)
    assert stored.token_hash != token

    me = api.get("/api/v1/admin/auth/me", headers=bearer(token))
    assert me.status_code == 200
    assert me.json()["email"] == EMAIL

    logout = api.post("/api/v1/admin/auth/logout", headers=bearer(token))
    assert logout.status_code == 204
    assert logout.headers["Cache-Control"] == "no-store, private"
    after_logout = api.get("/api/v1/admin/auth/me", headers=bearer(token))
    assert after_logout.status_code == 401
    assert after_logout.json()["error"]["code"] == "invalid_credentials"


def test_expired_session_is_rejected(api: TestClient, admin: AdminUser, db: Session) -> None:
    token = create_session_token()
    db.add(
        AdminSession(
            admin_user_id=admin.id,
            token_hash=hash_session_token(token),
            expires_at=datetime.now(UTC) - timedelta(seconds=1),
        )
    )
    db.commit()
    assert api.get("/api/v1/admin/auth/me", headers=bearer(token)).status_code == 401


def test_inactive_admin_cannot_sign_in(api: TestClient, admin: AdminUser, db: Session) -> None:
    admin.is_active = False
    db.commit()
    assert login(api).status_code == 401


def test_repeated_failures_lock_the_account_even_for_the_right_password(
    api: TestClient, admin: AdminUser, db: Session
) -> None:
    for _ in range(MAX_FAILED_ATTEMPTS):
        assert login(api, password="wrong-password-value").status_code == 401

    locked = login(api)
    assert locked.status_code == 429
    assert locked.json()["error"]["code"] == "login_temporarily_limited"
    assert locked.headers["Retry-After"] == "900"
    record = db.get(AdminLoginRateLimit, EMAIL)
    assert record is not None
    assert record.failed_attempts == MAX_FAILED_ATTEMPTS
    assert record.locked_until is not None and record.locked_until > datetime.now(UTC)


def test_a_successful_login_clears_earlier_failures(
    api: TestClient, admin: AdminUser, db: Session
) -> None:
    for _ in range(MAX_FAILED_ATTEMPTS - 1):
        assert login(api, password="wrong-password-value").status_code == 401
    assert login(api).status_code == 200
    assert db.get(AdminLoginRateLimit, EMAIL) is None


def test_failures_outside_the_window_start_a_new_count(
    api: TestClient, admin: AdminUser, db: Session
) -> None:
    db.add(
        AdminLoginRateLimit(
            email_key=EMAIL,
            window_started_at=datetime.now(UTC) - timedelta(hours=1),
            failed_attempts=MAX_FAILED_ATTEMPTS - 1,
        )
    )
    db.commit()
    assert login(api, password="wrong-password-value").status_code == 401
    db.expire_all()
    assert db.get(AdminLoginRateLimit, EMAIL).failed_attempts == 1
    assert login(api).status_code == 200


def test_production_login_stays_closed_and_creates_no_session(
    api: TestClient, admin: AdminUser, db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(admin_auth, "get_settings", lambda: Settings(app_env="production"))
    response = login(api)
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "production_auth_not_enabled"
    assert db.scalar(select(func.count(AdminSession.id))) == 0
