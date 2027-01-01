"""Encrypted TOTP MFA enrollment, recovery, and session step-up."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta

import pyotp
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import AuditEvent, UserAccount, UserSession


class MFAError(Exception):
    """Expected MFA rejection safe to map to an API response."""


class MFAConfigurationError(MFAError):
    """MFA cannot run because its encryption key is unavailable or invalid."""


def _fernet() -> Fernet:
    key = get_settings().mfa_encryption_key
    if not key:
        raise MFAConfigurationError("MFA encryption is not configured.")
    try:
        return Fernet(key.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise MFAConfigurationError("MFA encryption key is invalid.") from exc


def _encrypt(secret: str) -> str:
    return _fernet().encrypt(secret.encode("utf-8")).decode("ascii")


def _decrypt(encrypted_secret: str) -> str:
    try:
        return _fernet().decrypt(encrypted_secret.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, UnicodeEncodeError) as exc:
        raise MFAConfigurationError("Stored MFA secret could not be decrypted.") from exc


def _aware(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def _ensure_not_locked(account: UserAccount, now: datetime) -> None:
    if account.mfa_locked_until:
        locked_until = _aware(account.mfa_locked_until)
        if locked_until > now:
            raise MFAError("MFA verification is temporarily locked. Try again later.")
        account.mfa_locked_until = None
        account.mfa_failed_attempts = 0


def _record_failed_attempt(db: Session, account: UserAccount, now: datetime) -> None:
    account.mfa_failed_attempts += 1
    if account.mfa_failed_attempts >= 5:
        account.mfa_locked_until = now + timedelta(minutes=15)
    db.commit()


def _reset_failed_attempts(account: UserAccount) -> None:
    account.mfa_failed_attempts = 0
    account.mfa_locked_until = None


def begin_mfa_enrollment(
    db: Session,
    *,
    account: UserAccount,
    session: UserSession,
    issuer: str = "Khowar Dataset",
) -> dict[str, str | int]:
    now = datetime.now(UTC)
    if _aware(session.created_at) < now - timedelta(minutes=5):
        raise MFAError("Sign in again before starting MFA enrollment.")
    _ensure_not_locked(account, now)
    if account.mfa_enabled:
        raise MFAError("MFA is already enabled for this account.")
    secret = pyotp.random_base32()
    account.mfa_pending_secret_encrypted = _encrypt(secret)
    account.mfa_pending_expires_at = now + timedelta(minutes=10)
    _reset_failed_attempts(account)
    db.commit()
    label = account.email or account.username or str(account.id)
    uri = pyotp.TOTP(secret).provisioning_uri(name=label, issuer_name=issuer)
    return {"secret": secret, "otpauth_uri": uri, "expires_in_seconds": 600}


def _valid_totp(
    secret: str,
    code: str,
    now: datetime,
    last_counter: int | None,
) -> int | None:
    normalized = code.strip().replace(" ", "")
    if len(normalized) != 6 or not normalized.isdigit():
        return None
    totp = pyotp.TOTP(secret)
    current_counter = int(now.timestamp()) // totp.interval
    for counter in range(current_counter - 1, current_counter + 2):
        if last_counter is not None and counter <= last_counter:
            continue
        expected = totp.at(counter * totp.interval)
        if hmac.compare_digest(normalized, expected):
            return counter
    return None


def verify_mfa_enrollment(
    db: Session,
    *,
    account_id: object,
    code: str,
) -> list[str]:
    account = db.scalar(select(UserAccount).where(UserAccount.id == account_id).with_for_update())
    if account is None or not account.mfa_pending_secret_encrypted or not account.mfa_pending_expires_at:
        raise MFAError("No active MFA enrollment was found.")
    now = datetime.now(UTC)
    _ensure_not_locked(account, now)
    if _aware(account.mfa_pending_expires_at) <= now:
        account.mfa_pending_secret_encrypted = None
        account.mfa_pending_expires_at = None
        db.commit()
        raise MFAError("MFA enrollment expired. Start again.")
    secret = _decrypt(account.mfa_pending_secret_encrypted)
    matched_counter = _valid_totp(secret, code, now, account.mfa_last_totp_counter)
    if matched_counter is None:
        _record_failed_attempt(db, account, now)
        raise MFAError("Invalid verification code.")
    account.mfa_last_totp_counter = matched_counter

    recovery_codes = [secrets.token_urlsafe(10) for _ in range(10)]
    account.mfa_secret_encrypted = account.mfa_pending_secret_encrypted
    account.mfa_pending_secret_encrypted = None
    account.mfa_pending_expires_at = None
    account.mfa_recovery_code_hashes = [
        hashlib.sha256(value.encode("utf-8")).hexdigest() for value in recovery_codes
    ]
    account.mfa_enabled = True
    _reset_failed_attempts(account)
    db.add(
        AuditEvent(
            actor_type="USER_ACCOUNT",
            actor_id=str(account.id),
            action="MFA_ENABLED",
            resource_type="USER_ACCOUNT",
            resource_id=str(account.id),
            event_metadata={"method": "TOTP", "recovery_codes_issued": len(recovery_codes)},
        )
    )
    db.commit()
    return recovery_codes


def step_up_session_with_mfa(
    db: Session,
    *,
    account: UserAccount,
    session: UserSession,
    code: str,
) -> datetime:
    now = datetime.now(UTC)
    _ensure_not_locked(account, now)
    if not account.mfa_enabled or not account.mfa_secret_encrypted:
        raise MFAError("MFA is not enabled for this account.")

    secret = _decrypt(account.mfa_secret_encrypted)
    matched_counter = _valid_totp(secret, code, now, account.mfa_last_totp_counter)
    auth_strength = "PASSWORD+TOTP"
    if matched_counter is None:
        supplied_hash = hashlib.sha256(code.strip().encode("utf-8")).hexdigest()
        matched_index = next(
            (
                index
                for index, stored_hash in enumerate(account.mfa_recovery_code_hashes)
                if hmac.compare_digest(supplied_hash, stored_hash)
            ),
            None,
        )
        if matched_index is None:
            _record_failed_attempt(db, account, now)
            raise MFAError("Invalid verification code or recovery code.")
        remaining_codes = list(account.mfa_recovery_code_hashes)
        remaining_codes.pop(matched_index)
        account.mfa_recovery_code_hashes = remaining_codes
        auth_strength = "PASSWORD+RECOVERY_CODE"
    else:
        account.mfa_last_totp_counter = matched_counter

    _reset_failed_attempts(account)
    session.mfa_authenticated_at = now
    session.auth_strength = auth_strength
    db.add(
        AuditEvent(
            actor_type="USER_ACCOUNT",
            actor_id=str(account.id),
            action="MFA_STEP_UP",
            resource_type="USER_SESSION",
            resource_id=str(session.id),
            event_metadata={"method": auth_strength},
        )
    )
    db.commit()
    return now
