from typing import Annotated

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import AccountStatus, UserAccount, UserSession
from app.security import hash_session_token


def unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail={"code": "invalid_or_expired_session", "message": "Sign in to continue"},
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_session(
    db: Annotated[Session, Depends(get_db)],
    authorization: Annotated[str | None, Header()] = None,
) -> tuple[UserAccount, UserSession]:
    if not authorization or not authorization.startswith("Bearer "):
        raise unauthorized()
    raw_token = authorization.removeprefix("Bearer ").strip()
    if not raw_token or len(raw_token) > 256:
        raise unauthorized()

    session = db.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_session_token(raw_token),
            UserSession.revoked_at.is_(None),
        )
    )
    if session is None:
        raise unauthorized()
    account = db.get(UserAccount, session.user_account_id)
    if account is None or account.status != AccountStatus.ACTIVE:
        raise unauthorized()
    from datetime import UTC, datetime

    expires_at = session.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    if expires_at <= datetime.now(UTC):
        raise unauthorized()
    return account, session


def get_current_account(
    identity: tuple[UserAccount, UserSession] = Depends(get_current_session),
) -> UserAccount:
    return identity[0]


CurrentAccount = Annotated[UserAccount, Depends(get_current_account)]
