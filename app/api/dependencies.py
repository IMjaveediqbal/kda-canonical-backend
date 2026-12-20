from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import AccountRole, AccountStatus, UserAccount, UserSession
from app.rbac import Permission, has_permission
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


def require_permission(
    permission: Permission,
    *,
    require_recent_mfa: bool = False,
) -> Callable:
    """Build a fail-closed dependency for a specific backend permission."""

    def dependency(
        identity: tuple[UserAccount, UserSession] = Depends(get_current_session),
    ) -> UserAccount:
        account, session = identity
        if not has_permission(account.role, permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": "permission_denied", "permission": permission.value},
            )
        privileged_admin = account.role in {AccountRole.ADMIN, AccountRole.SUPER_ADMIN}
        if require_recent_mfa or (privileged_admin and permission != Permission.CONTRIBUTE):
            verified_at = session.mfa_authenticated_at
            if verified_at is not None and verified_at.tzinfo is None:
                verified_at = verified_at.replace(tzinfo=UTC)
            if verified_at is None or verified_at < datetime.now(UTC) - timedelta(minutes=10):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={"code": "mfa_step_up_required", "message": "Complete a recent MFA check"},
                )
        return account

    return dependency


AdminPanelAccount = Annotated[
    UserAccount,
    Depends(require_permission(Permission.ACCESS_ADMIN_PANEL, require_recent_mfa=True)),
]
