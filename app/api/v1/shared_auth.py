from datetime import UTC, datetime, timedelta
from typing import Annotated

import bcrypt
from fastapi import APIRouter, Depends, Header, HTTPException, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.dependencies import CurrentAccount, get_current_session
from app.db import get_db
from app.models import AccountRole, PasswordHashScheme, UserAccount, UserSession
from app.rbac import ROLE_PERMISSIONS, Permission
from app.schemas.shared_auth import (
    AccountProfile,
    CurrentAccountResponse,
    PublicRegistrationRequest,
    SharedLoginRequest,
    SharedSessionResponse,
)
from app.security import (
    create_session_token,
    hash_password,
    hash_session_token,
    verify_login_password,
)
from app.security_rate_limit import clear_login_failures, login_is_locked, record_failed_login
from app.services.account_management import AccountManagementError, register_contributor_account

router = APIRouter(prefix="/auth", tags=["shared-auth"])
SESSION_HOURS = 12


def _invalid_login() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail={"code": "invalid_credentials", "message": "Invalid username/email or password"},
        headers={"WWW-Authenticate": "Bearer"},
    )


def _verify_account_password(password: str, account: UserAccount | None) -> bool:
    if account is None or not account.password_hash:
        return verify_login_password(password, None)
    if account.password_hash_scheme == PasswordHashScheme.BCRYPT:
        try:
            valid = bcrypt.checkpw(password.encode("utf-8"), account.password_hash.encode("utf-8"))
        except (ValueError, TypeError):
            valid = False
        if not valid:
            verify_login_password(password, None)
        return valid
    if account.password_hash_scheme == PasswordHashScheme.ARGON2ID:
        return verify_login_password(password, account.password_hash)
    # Provider-only or unknown credential schemes fail closed.
    verify_login_password(password, None)
    return False


def _session_response(raw_token: str, expires_at: datetime, account: UserAccount) -> SharedSessionResponse:
    permissions = ROLE_PERMISSIONS.get(account.role, frozenset())
    if account.role in {AccountRole.ADMIN, AccountRole.SUPER_ADMIN}:
        permissions = frozenset({Permission.CONTRIBUTE})
    return SharedSessionResponse(
        access_token=raw_token,
        expires_at=expires_at,
        account=AccountProfile.model_validate(account),
        permissions=sorted(permission.value for permission in permissions),
    )


@router.post("/register", response_model=AccountProfile, status_code=status.HTTP_201_CREATED)
def register(
    payload: PublicRegistrationRequest,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
) -> AccountProfile:
    try:
        account = register_contributor_account(
            db,
            email=str(payload.email),
            username=payload.username,
            display_name=payload.display_name,
            password_hash=hash_password(payload.password.get_secret_value()),
            password_hash_scheme=PasswordHashScheme.ARGON2ID,
        )
    except AccountManagementError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "account_registration_conflict", "message": str(exc)},
        ) from exc
    response.headers["Cache-Control"] = "no-store, private"
    return AccountProfile.model_validate(account)


@router.post("/login", response_model=SharedSessionResponse)
def login(
    payload: SharedLoginRequest,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
) -> SharedSessionResponse:
    identifier = payload.identifier.strip().lower()
    if login_is_locked(db, identifier):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={"code": "login_temporarily_limited", "message": "Try again later"},
            headers={"Retry-After": "900"},
        )
    account = db.scalar(
        select(UserAccount).where(
            func.lower(UserAccount.email) == identifier
            if "@" in identifier
            else func.lower(UserAccount.username) == identifier
        )
    )
    password_valid = _verify_account_password(payload.password.get_secret_value(), account)
    if account is None or not password_valid or account.status.value != "ACTIVE":
        record_failed_login(db, identifier)
        raise _invalid_login()

    if account.password_hash_scheme == PasswordHashScheme.BCRYPT:
        account.password_hash = hash_password(payload.password.get_secret_value())
        account.password_hash_scheme = PasswordHashScheme.ARGON2ID
    clear_login_failures(db, identifier)

    raw_token = create_session_token()
    expires_at = datetime.now(UTC) + timedelta(hours=SESSION_HOURS)
    db.add(
        UserSession(
            user_account_id=account.id,
            token_hash=hash_session_token(raw_token),
            expires_at=expires_at,
            auth_strength="PASSWORD",
        )
    )
    db.commit()
    db.refresh(account)
    response.headers["Cache-Control"] = "no-store, private"
    response.headers["Pragma"] = "no-cache"
    return _session_response(raw_token, expires_at, account)


@router.get("/me", response_model=CurrentAccountResponse)
def me(
    response: Response,
    identity: tuple[UserAccount, UserSession] = Depends(get_current_session),
) -> CurrentAccountResponse:
    response.headers["Cache-Control"] = "no-store, private"
    response.headers["Pragma"] = "no-cache"
    account, session = identity
    permissions = ROLE_PERMISSIONS.get(account.role, frozenset())
    if account.role in {AccountRole.ADMIN, AccountRole.SUPER_ADMIN} and session.mfa_authenticated_at is None:
        permissions = frozenset({Permission.CONTRIBUTE})
    return CurrentAccountResponse(
        account=AccountProfile.model_validate(account),
        permissions=sorted(permission.value for permission in permissions),
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    response: Response,
    account: CurrentAccount,
    db: Annotated[Session, Depends(get_db)],
    authorization: Annotated[str | None, Header()] = None,
) -> Response:
    # Resolve the presented opaque token again and revoke only that session.
    raw_token = authorization.removeprefix("Bearer ").strip() if authorization else ""
    session = db.scalar(
        select(UserSession).where(
            UserSession.user_account_id == account.id,
            UserSession.token_hash == hash_session_token(raw_token),
            UserSession.revoked_at.is_(None),
        )
    )
    if session is not None:
        session.revoked_at = datetime.now(UTC)
        db.commit()
    response.headers["Cache-Control"] = "no-store, private"
    response.status_code = status.HTTP_204_NO_CONTENT
    return response
