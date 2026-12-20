import hashlib
import secrets

from pwdlib import PasswordHash

_password_hash = PasswordHash.recommended()
# A random process-local hash makes unknown-account login attempts perform
# an Argon2 verification too, reducing a useful account-enumeration timing signal.
_dummy_password_hash = _password_hash.hash(secrets.token_urlsafe(32))


def hash_password(password: str) -> str:
    if len(password) < 12:
        raise ValueError("Passwords must contain at least 12 characters")
    return _password_hash.hash(password)


def verify_password(password: str, encoded_hash: str) -> bool:
    try:
        return _password_hash.verify(password, encoded_hash)
    except Exception:  # noqa: BLE001 - malformed/unknown stored hash must fail as an auth miss.
        return False


def verify_login_password(password: str, encoded_hash: str | None) -> bool:
    """Verify a login password without skipping Argon2 work for unknown users."""
    return verify_password(password, encoded_hash or _dummy_password_hash)


def create_session_token() -> str:
    return secrets.token_urlsafe(32)


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
