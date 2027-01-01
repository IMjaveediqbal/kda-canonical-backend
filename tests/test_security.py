from datetime import UTC

import pytest

from app import security
from app.security import (
    create_session_token,
    hash_password,
    hash_session_token,
    verify_login_password,
    verify_password,
)


def test_password_hash_verifies_without_exposing_plaintext() -> None:
    password = "a-long-test-password-2026"
    encoded = hash_password(password)

    assert encoded != password
    assert verify_password(password, encoded)
    assert not verify_password("a-different-password", encoded)


def test_an_unreadable_stored_hash_never_matches() -> None:
    assert not verify_password("a-long-test-password-2026", "not-a-password-hash")
    assert not verify_password("a-long-test-password-2026", "$argon2id$v=19$corrupted")


def test_unexpected_verification_errors_are_not_reported_as_wrong_passwords(monkeypatch) -> None:
    def broken_verify(password: str, encoded_hash: str) -> bool:
        raise RuntimeError("hasher bug")

    monkeypatch.setattr(security._password_hash, "verify", broken_verify)
    with pytest.raises(RuntimeError):
        verify_password("a-long-test-password-2026", "any-hash")


def test_unknown_account_login_still_uses_password_verification_path() -> None:
    assert not verify_login_password("any-password-value", None)


def test_session_tokens_are_random_and_only_hashes_are_stored() -> None:
    first = create_session_token()
    second = create_session_token()

    assert first != second
    assert len(hash_session_token(first)) == 64
    assert hash_session_token(first) != first


def test_short_password_is_rejected() -> None:
    try:
        hash_password("short")
    except ValueError:
        return
    raise AssertionError("short password should be rejected")


def test_login_rate_limit_policy_is_bounded() -> None:
    from app.security_rate_limit import LOCKOUT_MINUTES, MAX_FAILED_ATTEMPTS, WINDOW_MINUTES

    assert MAX_FAILED_ATTEMPTS == 5
    assert WINDOW_MINUTES == 15
    assert LOCKOUT_MINUTES == 15


def test_admin_session_validation_rejects_expired_revoked_and_disabled() -> None:
    from datetime import datetime, timedelta
    from types import SimpleNamespace

    from app.api.v1.admin_auth import _session_is_valid

    now = datetime.now(UTC)
    admin = SimpleNamespace(is_active=True)
    valid = SimpleNamespace(revoked_at=None, expires_at=now + timedelta(minutes=5))
    assert _session_is_valid(valid, admin)

    expired = SimpleNamespace(revoked_at=None, expires_at=now - timedelta(seconds=1))
    assert not _session_is_valid(expired, admin)

    revoked = SimpleNamespace(revoked_at=now, expires_at=now + timedelta(minutes=5))
    assert not _session_is_valid(revoked, admin)
    assert not _session_is_valid(valid, SimpleNamespace(is_active=False))
    assert not _session_is_valid(None, admin)


def test_admin_session_validation_normalizes_naive_expiry() -> None:
    from datetime import datetime, timedelta
    from types import SimpleNamespace

    from app.api.v1.admin_auth import _session_is_valid

    expiry = (datetime.now(UTC) + timedelta(minutes=5)).replace(tzinfo=None)
    session = SimpleNamespace(revoked_at=None, expires_at=expiry)
    assert _session_is_valid(session, SimpleNamespace(is_active=True))
