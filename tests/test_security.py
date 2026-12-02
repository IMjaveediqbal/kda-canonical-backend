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
