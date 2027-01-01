from collections.abc import Generator  # noqa: I001
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from firebase_admin import auth, exceptions
from google.auth.exceptions import DefaultCredentialsError

from app.api.v1 import shared_auth
from app.services import firebase_identity
from app.core.config import Settings
from app.db import Base, get_db
from app.main import app
from app.models import (
    AccountRole,
    AuditEvent,
    IdentityProviderLink,
    PasswordHashScheme,
    UserAccount,
    UserSession,
)
from app.security import hash_password, hash_session_token


PROJECT_ID = "kda-test-project"
ISSUER = f"https://securetoken.google.com/{PROJECT_ID}"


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

    app.dependency_overrides[get_db] = override_get_db
    app.state._test_engine = engine
    monkeypatch.setattr(
        shared_auth,
        "get_settings",
        lambda: Settings(firebase_project_id=PROJECT_ID),
    )
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)
    engine.dispose()


def claims(**overrides: Any) -> dict[str, Any]:
    value: dict[str, Any] = {
        "uid": "firebase-uid-123",
        "sub": "firebase-uid-123",
        "aud": PROJECT_ID,
        "iss": ISSUER,
        "email": "firebase.user@example.com",
        "email_verified": True,
        "name": "Firebase User",
    }
    value.update(overrides)
    return value


def test_verified_firebase_identity_creates_level_zero_contributor_and_session(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(shared_auth, "verify_firebase_id_token", lambda token: claims())
    response = client.post(
        "/api/v1/auth/firebase/exchange",
        json={"id_token": "x" * 120},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["account"]["email"] == "firebase.user@example.com"
    assert body["account"]["role"] == "CONTRIBUTOR"
    assert body["account"]["contributor_level"] == 0
    assert "CONTRIBUTE" in body["permissions"]

    with Session(bind=client.app.state._test_engine) as db:
        account = db.scalar(select(UserAccount).where(UserAccount.email == "firebase.user@example.com"))
        link = db.scalar(select(IdentityProviderLink).where(IdentityProviderLink.provider_subject == "firebase-uid-123"))
        session = db.scalar(
            select(UserSession).where(
                UserSession.token_hash == hash_session_token(body["access_token"])
            )
        )
        assert account is not None and link is not None and session is not None
        assert link.user_account_id == account.id
        assert account.email_verified_at is not None
        assert session.auth_strength == "FIREBASE_ID_TOKEN"
        assert db.scalar(
            select(func.count(AuditEvent.id)).where(
                AuditEvent.action == "IDENTITY_PROVIDER_LINKED"
            )
        ) == 1


def test_linked_firebase_identity_reuses_same_canonical_account(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(shared_auth, "verify_firebase_id_token", lambda token: claims())
    first = client.post("/api/v1/auth/firebase/exchange", json={"id_token": "x" * 120})
    assert first.status_code == 200
    first_id = first.json()["account"]["id"]

    second = client.post("/api/v1/auth/firebase/exchange", json={"id_token": "y" * 120})
    assert second.status_code == 200
    assert second.json()["account"]["id"] == first_id

    with Session(bind=client.app.state._test_engine) as db:
        assert db.scalar(select(func.count(UserAccount.id))) == 1
        assert db.scalar(select(func.count(IdentityProviderLink.id))) == 1
        assert db.scalar(select(func.count(UserSession.id))) == 2


def test_matching_email_does_not_auto_link_existing_password_account(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.models import AccountRole

    with Session(bind=client.app.state._test_engine) as db:
        existing = UserAccount(
            email="firebase.user@example.com",
            username="existing-user",
            display_name="Existing Account",
            role=AccountRole.CONTRIBUTOR,
        )
        db.add(existing)
        db.commit()
        existing_id = existing.id

    monkeypatch.setattr(shared_auth, "verify_firebase_id_token", lambda token: claims())
    response = client.post("/api/v1/auth/firebase/exchange", json={"id_token": "x" * 120})
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "identity_link_required"

    with Session(bind=client.app.state._test_engine) as db:
        assert db.get(UserAccount, existing_id) is not None
        assert db.scalar(select(func.count(IdentityProviderLink.id))) == 0
        assert db.scalar(select(func.count(UserSession.id))) == 0


@pytest.mark.parametrize(
    "invalid_claims",
    [
        {"aud": "another-project"},
        {"iss": "https://securetoken.google.com/another-project"},
        {"sub": "different-uid"},
    ],
)
def test_invalid_firebase_claims_are_rejected_without_account_creation(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    invalid_claims: dict[str, Any],
) -> None:
    monkeypatch.setattr(
        shared_auth,
        "verify_firebase_id_token",
        lambda token: claims(**invalid_claims),
    )
    response = client.post("/api/v1/auth/firebase/exchange", json={"id_token": "x" * 120})
    assert response.status_code == 401
    with Session(bind=client.app.state._test_engine) as db:
        assert db.scalar(select(func.count(UserAccount.id))) == 0
        assert db.scalar(select(func.count(IdentityProviderLink.id))) == 0


@pytest.mark.parametrize("unverified_claims", [{"email_verified": False}, {"email": None}])
def test_unverified_email_is_told_to_verify_rather_than_signed_out(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    unverified_claims: dict[str, Any],
) -> None:
    monkeypatch.setattr(
        shared_auth, "verify_firebase_id_token", lambda token: claims(**unverified_claims)
    )
    response = client.post("/api/v1/auth/firebase/exchange", json={"id_token": "x" * 120})
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "email_verification_required"
    with Session(bind=client.app.state._test_engine) as db:
        assert db.scalar(select(func.count(UserAccount.id))) == 0
        assert db.scalar(select(func.count(UserSession.id))) == 0


@pytest.mark.parametrize(
    ("failure", "status_code", "code"),
    [
        (firebase_identity.FirebaseEmailNotVerified("unverified"), 403, "email_verification_required"),
        (firebase_identity.FirebaseIdentityUnavailable("outage"), 503, "firebase_identity_unavailable"),
        (auth.RevokedIdTokenError("revoked"), 401, "invalid_firebase_identity"),
    ],
)
def test_exchange_status_tells_the_client_what_to_do(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    failure: Exception,
    status_code: int,
    code: str,
) -> None:
    def fail(token: str) -> dict[str, Any]:
        raise failure

    monkeypatch.setattr(shared_auth, "verify_firebase_id_token", fail)
    response = client.post("/api/v1/auth/firebase/exchange", json={"id_token": "x" * 120})
    assert response.status_code == status_code
    assert response.json()["detail"]["code"] == code
    with Session(bind=client.app.state._test_engine) as db:
        assert db.scalar(select(func.count(UserSession.id))) == 0


def test_unexpected_errors_are_not_reported_as_an_invalid_token(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(token: str) -> dict[str, Any]:
        raise TypeError("bug in verification code")

    monkeypatch.setattr(shared_auth, "verify_firebase_id_token", broken)
    with pytest.raises(TypeError):
        client.post("/api/v1/auth/firebase/exchange", json={"id_token": "x" * 120})


@pytest.mark.parametrize(
    ("raised", "expected"),
    [
        (auth.InvalidIdTokenError("bad signature"), auth.InvalidIdTokenError),
        (auth.ExpiredIdTokenError("expired", None), auth.InvalidIdTokenError),
        (auth.RevokedIdTokenError("revoked"), auth.InvalidIdTokenError),
        (auth.UserDisabledError("disabled"), auth.UserDisabledError),
        (auth.UserNotFoundError("deleted"), auth.UserNotFoundError),
        (ValueError("not a string"), ValueError),
        (auth.CertificateFetchError("no network", None), firebase_identity.FirebaseIdentityUnavailable),
        (exceptions.UnavailableError("auth backend down"), firebase_identity.FirebaseIdentityUnavailable),
        (exceptions.PermissionDeniedError("service account lacks access"), firebase_identity.FirebaseIdentityUnavailable),
        (DefaultCredentialsError("no credentials"), firebase_identity.FirebaseIdentityUnavailable),
    ],
)
def test_verification_separates_rejected_tokens_from_unavailable_checks(
    monkeypatch: pytest.MonkeyPatch,
    raised: Exception,
    expected: type[Exception],
) -> None:
    def verify(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise raised

    monkeypatch.setattr(firebase_identity, "get_settings", lambda: Settings(firebase_project_id=PROJECT_ID))
    monkeypatch.setattr(firebase_identity, "_firebase_app", lambda: object())
    monkeypatch.setattr(firebase_identity.auth, "verify_id_token", verify)
    with pytest.raises(expected):
        firebase_identity.verify_firebase_id_token("x" * 120)


def test_verification_reports_a_genuine_token_without_verified_email(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(firebase_identity, "get_settings", lambda: Settings(firebase_project_id=PROJECT_ID))
    monkeypatch.setattr(firebase_identity, "_firebase_app", lambda: object())
    monkeypatch.setattr(
        firebase_identity.auth, "verify_id_token", lambda *a, **k: claims(email_verified=False)
    )
    with pytest.raises(firebase_identity.FirebaseEmailNotVerified):
        firebase_identity.verify_firebase_id_token("x" * 120)


def test_firebase_verification_failure_fails_closed(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def reject(token: str) -> dict[str, Any]:
        raise ValueError("invalid signature")

    monkeypatch.setattr(shared_auth, "verify_firebase_id_token", reject)
    response = client.post("/api/v1/auth/firebase/exchange", json={"id_token": "x" * 120})
    assert response.status_code == 401


def _create_canonical_password_session(
    client: TestClient,
    *,
    email: str = "firebase.user@example.com",
    role: AccountRole = AccountRole.CONTRIBUTOR,
) -> tuple[str, str]:
    with Session(bind=client.app.state._test_engine) as db:
        account = UserAccount(
            email=email,
            display_name="Existing KDA Account",
            role=role,
            password_hash=hash_password("a-long-test-password-123"),
            password_hash_scheme=PasswordHashScheme.ARGON2ID,
        )
        db.add(account)
        db.commit()
        account_id = str(account.id)
    login = client.post(
        "/api/v1/auth/login",
        json={"identifier": email, "password": "a-long-test-password-123"},
    )
    assert login.status_code == 200
    return account_id, login.json()["access_token"]


def test_firebase_link_requires_both_canonical_session_and_verified_firebase_identity(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    account_id, canonical_token = _create_canonical_password_session(client)
    monkeypatch.setattr(shared_auth, "verify_firebase_id_token", lambda token: claims())

    linked = client.post(
        "/api/v1/auth/firebase/link",
        headers={"Authorization": f"Bearer {canonical_token}"},
        json={"id_token": "x" * 120},
    )
    assert linked.status_code == 200
    assert linked.json() == {
        "linked": True,
        "already_linked": False,
        "account_id": account_id,
    }

    exchanged = client.post(
        "/api/v1/auth/firebase/exchange",
        json={"id_token": "x" * 120},
    )
    assert exchanged.status_code == 200
    assert exchanged.json()["account"]["id"] == account_id

    repeated = client.post(
        "/api/v1/auth/firebase/link",
        headers={"Authorization": f"Bearer {canonical_token}"},
        json={"id_token": "x" * 120},
    )
    assert repeated.status_code == 200
    assert repeated.json()["already_linked"] is True


def test_firebase_link_rejects_email_mismatch_and_anonymous_link_attempt(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _account_id, canonical_token = _create_canonical_password_session(
        client,
        email="different@example.com",
    )
    monkeypatch.setattr(shared_auth, "verify_firebase_id_token", lambda token: claims())
    mismatch = client.post(
        "/api/v1/auth/firebase/link",
        headers={"Authorization": f"Bearer {canonical_token}"},
        json={"id_token": "x" * 120},
    )
    assert mismatch.status_code == 409
    assert mismatch.json()["detail"]["code"] == "identity_email_mismatch"

    unauthenticated = client.post(
        "/api/v1/auth/firebase/link",
        json={"id_token": "x" * 120},
    )
    assert unauthenticated.status_code == 401


def test_firebase_link_rejects_uid_already_owned_by_another_account(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _account_id, canonical_token = _create_canonical_password_session(client)
    with Session(bind=client.app.state._test_engine) as db:
        other = UserAccount(
            email="other@example.com",
            display_name="Other Account",
            role=AccountRole.CONTRIBUTOR,
        )
        db.add(other)
        db.flush()
        db.add(
            IdentityProviderLink(
                user_account_id=other.id,
                provider="firebase",
                issuer=ISSUER,
                provider_subject="firebase-uid-123",
                verification_method="TEST_FIXTURE",
            )
        )
        db.commit()

    monkeypatch.setattr(shared_auth, "verify_firebase_id_token", lambda token: claims())
    response = client.post(
        "/api/v1/auth/firebase/link",
        headers={"Authorization": f"Bearer {canonical_token}"},
        json={"id_token": "x" * 120},
    )
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "identity_already_linked"


def test_admin_firebase_link_requires_recent_mfa(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _account_id, canonical_token = _create_canonical_password_session(
        client,
        role=AccountRole.ADMIN,
    )
    monkeypatch.setattr(shared_auth, "verify_firebase_id_token", lambda token: claims())
    response = client.post(
        "/api/v1/auth/firebase/link",
        headers={"Authorization": f"Bearer {canonical_token}"},
        json={"id_token": "x" * 120},
    )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "mfa_step_up_required"
