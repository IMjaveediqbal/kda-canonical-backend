"""Shared identity on PostgreSQL: the audit trigger and the account flows clients will use.

The other shared-identity tests run on SQLite, which cannot execute the append-only audit
trigger from migration 0004 or exercise PostgreSQL's constraint and JSON behaviour.
"""

from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.api.v1 import shared_auth
from app.core.config import Settings
from app.models import AccountRole, AuditEvent, IdentityProviderLink, UserAccount

PROJECT_ID = "kda-postgres-test"
PASSWORD = "a-long-contributor-password-2027"


def test_audit_events_cannot_be_changed_or_deleted(db: Session) -> None:
    event = AuditEvent(actor_type="SYSTEM", action="TEST_EVENT", resource_type="TEST")
    db.add(event)
    db.commit()

    for statement in (
        text("UPDATE audit_events SET action = 'TAMPERED' WHERE id = :id"),
        text("DELETE FROM audit_events WHERE id = :id"),
    ):
        with pytest.raises(DBAPIError, match="append-only"), db.begin_nested():
            db.execute(statement, {"id": event.id})

    db.expire_all()
    assert db.get(AuditEvent, event.id).action == "TEST_EVENT"


def test_contributor_register_login_me_logout(api: TestClient, db: Session) -> None:
    registered = api.post(
        "/api/v1/auth/register",
        json={
            "email": "Contributor@Example.org",
            "username": "khowar_speaker",
            "display_name": "Khowar Speaker",
            "password": PASSWORD,
            # Public signup must ignore any attempt to choose a role or level.
            "role": "SUPER_ADMIN",
            "contributor_level": 9,
        },
    )
    assert registered.status_code == 201
    assert registered.json()["role"] == "CONTRIBUTOR"
    assert registered.json()["contributor_level"] == 0

    login = api.post(
        "/api/v1/auth/login",
        json={"identifier": "contributor@example.org", "password": PASSWORD},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    assert login.json()["permissions"] == ["CONTRIBUTE"]

    headers = {"Authorization": f"Bearer {token}"}
    me = api.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["account"]["username"] == "khowar_speaker"

    assert api.post("/api/v1/auth/logout", headers=headers).status_code == 204
    after = api.get("/api/v1/auth/me", headers=headers)
    assert after.status_code == 401
    assert after.json()["error"]["code"] == "invalid_or_expired_session"


def test_duplicate_registration_is_a_conflict(api: TestClient) -> None:
    body = {"email": "dup@example.org", "display_name": "Duplicate", "password": PASSWORD}
    assert api.post("/api/v1/auth/register", json=body).status_code == 201
    again = api.post("/api/v1/auth/register", json={**body, "email": "DUP@example.org"})
    assert again.status_code == 409
    assert again.json()["error"]["code"] == "account_registration_conflict"


def _claims(**overrides: Any) -> dict[str, Any]:
    claims: dict[str, Any] = {
        "uid": "firebase-uid-pg",
        "sub": "firebase-uid-pg",
        "aud": PROJECT_ID,
        "iss": f"https://securetoken.google.com/{PROJECT_ID}",
        "email": "android.user@example.org",
        "email_verified": True,
        "name": "Android User",
    }
    claims.update(overrides)
    return claims


@pytest.fixture()
def firebase(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shared_auth, "get_settings", lambda: Settings(firebase_project_id=PROJECT_ID))
    monkeypatch.setattr(shared_auth, "verify_firebase_id_token", lambda token: _claims())


def test_firebase_exchange_creates_one_contributor_and_reuses_it(
    api: TestClient, db: Session, firebase: None
) -> None:
    first = api.post("/api/v1/auth/firebase/exchange", json={"id_token": "x" * 120})
    assert first.status_code == 200
    account_id = first.json()["account"]["id"]
    assert first.json()["account"]["role"] == AccountRole.CONTRIBUTOR.value

    second = api.post("/api/v1/auth/firebase/exchange", json={"id_token": "x" * 120})
    assert second.status_code == 200
    assert second.json()["account"]["id"] == account_id
    assert second.json()["access_token"] != first.json()["access_token"]

    link = db.scalar(select(IdentityProviderLink))
    assert link is not None
    assert str(link.user_account_id) == account_id
    assert link.provenance == {"project_id": PROJECT_ID, "email_verified": True}
    assert db.scalar(select(func.count(UserAccount.id))) == 1
    assert db.scalar(
        select(func.count(AuditEvent.id)).where(AuditEvent.action == "IDENTITY_PROVIDER_LINKED")
    ) == 1
