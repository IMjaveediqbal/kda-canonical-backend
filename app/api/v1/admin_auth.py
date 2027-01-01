from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db import get_db
from app.models import AdminSession, AdminUser
from app.schemas.admin_auth import AdminIdentity, AdminLoginRequest, AdminSessionResponse
from app.schemas.errors import error_responses
from app.security import create_session_token, hash_session_token, verify_login_password
from app.security_rate_limit import clear_login_failures, login_is_locked, record_failed_login

# Transitional legacy endpoint. The target Admin Panel must authenticate the
# same UserAccount used by contributors through the shared identity service.
# Keep production fail-closed until that service and MFA are implemented.
router = APIRouter(prefix="/admin/auth", tags=["admin-auth"])
SESSION_HOURS = 8


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail={"code": "invalid_credentials", "message": "Invalid email or password"},
        headers={"WWW-Authenticate": "Bearer"},
    )


def _session_is_valid(session: AdminSession | None, admin: AdminUser | None) -> bool:
    if session is None or admin is None or not admin.is_active or session.revoked_at is not None:
        return False
    expires_at = session.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    return expires_at > datetime.now(UTC)


def _current_session(
    db: Annotated[Session, Depends(get_db)],
    authorization: Annotated[str | None, Header()] = None,
) -> tuple[AdminUser, AdminSession]:
    if not authorization or not authorization.startswith("Bearer "):
        raise _unauthorized()
    raw_token = authorization.removeprefix("Bearer ").strip()
    if not raw_token or len(raw_token) > 256:
        raise _unauthorized()

    session = db.scalar(
        select(AdminSession).where(
            AdminSession.token_hash == hash_session_token(raw_token),
        )
    )
    admin = db.get(AdminUser, session.admin_user_id)
    if not _session_is_valid(session, admin):
        raise _unauthorized()
    return admin, session


_INVALID_SESSION = "Missing, expired or revoked admin session (invalid_credentials)."


@router.post(
    "/login",
    response_model=AdminSessionResponse,
    responses=error_responses({
        401: "Wrong email or password, or an inactive account (invalid_credentials).",
        429: "Too many failed attempts; see Retry-After (login_temporarily_limited).",
        503: "Admin login is disabled in production until MFA exists "
        "(production_auth_not_enabled).",
    }),
)
def login(
    payload: AdminLoginRequest,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
) -> AdminSessionResponse:
    normalized_email = payload.email.lower()
    if login_is_locked(db, normalized_email):
        raise HTTPException(status_code=429, detail={"code": "login_temporarily_limited"}, headers={"Retry-After": "900"})
    admin = db.scalar(select(AdminUser).where(AdminUser.email == normalized_email))
    password_hash = admin.password_hash if admin is not None else None
    password_valid = verify_login_password(payload.password, password_hash)
    if admin is None or not password_valid or not admin.is_active:
        record_failed_login(db, normalized_email)
        raise _unauthorized()
    clear_login_failures(db, normalized_email)
    # A boolean enrollment flag is not an MFA challenge. Keep privileged login
    # closed in production until a real second-factor challenge is implemented.
    if get_settings().app_env == "production":
        raise HTTPException(
            status_code=503,
            detail={"code": "production_auth_not_enabled", "message": "Production admin authentication is not yet enabled"},
        )

    raw_token = create_session_token()
    expires_at = datetime.now(UTC) + timedelta(hours=SESSION_HOURS)
    db.add(
        AdminSession(
            admin_user_id=admin.id,
            token_hash=hash_session_token(raw_token),
            expires_at=expires_at,
        )
    )
    db.commit()
    response.headers["Cache-Control"] = "no-store, private"
    response.headers["Pragma"] = "no-cache"
    return AdminSessionResponse(
        access_token=raw_token,
        expires_at=expires_at,
        admin=AdminIdentity.model_validate(admin),
    )


@router.get(
    "/me", response_model=AdminIdentity, responses=error_responses({401: _INVALID_SESSION})
)
def me(
    response: Response,
    identity: Annotated[tuple[AdminUser, AdminSession], Depends(_current_session)],
) -> AdminIdentity:
    response.headers["Cache-Control"] = "no-store, private"
    response.headers["Pragma"] = "no-cache"
    return AdminIdentity.model_validate(identity[0])


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    responses=error_responses({401: _INVALID_SESSION}),
)
def logout(
    identity: Annotated[tuple[AdminUser, AdminSession], Depends(_current_session)],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    identity[1].revoked_at = datetime.now(UTC)
    db.commit()
    # Return a fresh response: FastAPI's injected Response has no status code, and returning it
    # made servers fail to send any reply at all.
    return Response(
        status_code=status.HTTP_204_NO_CONTENT, headers={"Cache-Control": "no-store, private"}
    )
