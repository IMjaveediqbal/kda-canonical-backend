from app.security import create_session_token, hash_password, hash_session_token, verify_password


def test_password_hash_is_not_plaintext_and_verifies() -> None:
    encoded = hash_password("correct horse battery staple")
    assert encoded != "correct horse battery staple"
    assert verify_password("correct horse battery staple", encoded)
    assert not verify_password("wrong password", encoded)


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
