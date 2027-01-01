from datetime import UTC, datetime, timedelta
from typing import Annotated

import bcrypt
from fastapi import APIRouter, Depends, Header, HTTPException, Response, status
from firebase_admin.exceptions import FirebaseError
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.dependencies import CurrentAccount, get_current_session
from app.core.config import get_settings
from app.db import get_db
from app.models import (
    AccountRole,
    AccountStatus,
    AuditEvent,
    IdentityProviderLink,
    PasswordHashScheme,
    UserAccount,
    UserSession,
)
from app.rbac import ROLE_PERMISSIONS, Permission
from app.schemas.firebase_identity import FirebaseExchangeRequest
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
from app.services.firebase_identity import FirebaseEmailNotVerified, verify_firebase_id_token

router = APIRouter(prefix="/auth", tags=["shared-auth"])
SESSION_HOURS = 12


def _invalid_login() -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={"code": "invalid_credentials", "message": "Invalid username/email or password"}, headers={"WWW-Authenticate": "Bearer"})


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
    verify_login_password(password, None)
    return False


def _verified_firebase_identity(id_token: str) -> tuple[dict, str, str, str]:
    """Return (claims, uid, email, issuer) for a verified Firebase ID token.

    Each failure gets its own status so clients can react correctly: 401 means the token must not
    be used again, 403 email_verification_required means the user should verify their address,
    and 503 means the backend could not check the token and the client should retry later.
    """
    project_id = get_settings().firebase_project_id
    if not project_id:
        raise _firebase_unavailable()
    try:
        claims = verify_firebase_id_token(id_token)
    except RuntimeError as exc:
        raise _firebase_unavailable() from exc
    except FirebaseEmailNotVerified as exc:
        raise _email_verification_required() from exc
    except (ValueError, FirebaseError) as exc:
        raise _invalid_firebase_identity() from exc

    uid = claims.get("uid")
    email = str(claims.get("email") or "").strip().lower()
    issuer = f"https://securetoken.google.com/{project_id}"
    if not uid or claims.get("sub") != uid or claims.get("aud") != project_id or claims.get("iss") != issuer:
        raise _invalid_firebase_identity()
    if claims.get("email_verified") is not True or not email:
        raise _email_verification_required()
    if len(email) > 320:
        raise _invalid_firebase_identity()
    return claims, uid, email, issuer


def _invalid_firebase_identity() -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={"code": "invalid_firebase_identity"}, headers={"WWW-Authenticate": "Bearer"})


def _email_verification_required() -> HTTPException:
    return HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail={"code": "email_verification_required", "message": "Verify your email address, then sign in again."})


def _firebase_unavailable() -> HTTPException:
    return HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail={"code": "firebase_identity_unavailable"}, headers={"Retry-After": "30"})


def _session_response(raw_token: str, expires_at: datetime, account: UserAccount) -> SharedSessionResponse:
    permissions = ROLE_PERMISSIONS.get(account.role, frozenset())
    if account.role in {AccountRole.ADMIN, AccountRole.SUPER_ADMIN}:
        permissions = frozenset({Permission.CONTRIBUTE})
    return SharedSessionResponse(access_token=raw_token, expires_at=expires_at, account=AccountProfile.model_validate(account), permissions=sorted(permission.value for permission in permissions))


@router.post("/register", response_model=AccountProfile, status_code=status.HTTP_201_CREATED)
def register(payload: PublicRegistrationRequest, response: Response, db: Annotated[Session, Depends(get_db)]) -> AccountProfile:
    try:
        account = register_contributor_account(db, email=str(payload.email), username=payload.username, display_name=payload.display_name, password_hash=hash_password(payload.password.get_secret_value()), password_hash_scheme=PasswordHashScheme.ARGON2ID)
    except AccountManagementError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail={"code": "account_registration_conflict", "message": str(exc)}) from exc
    response.headers["Cache-Control"] = "no-store, private"
    return AccountProfile.model_validate(account)


@router.post("/login", response_model=SharedSessionResponse)
def login(payload: SharedLoginRequest, response: Response, db: Annotated[Session, Depends(get_db)]) -> SharedSessionResponse:
    identifier = payload.identifier.strip().lower()
    if login_is_locked(db, identifier):
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail={"code": "login_temporarily_limited", "message": "Try again later"}, headers={"Retry-After": "900"})
    account = db.scalar(select(UserAccount).where(func.lower(UserAccount.email) == identifier if "@" in identifier else func.lower(UserAccount.username) == identifier))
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
    db.add(UserSession(user_account_id=account.id, token_hash=hash_session_token(raw_token), expires_at=expires_at, auth_strength="PASSWORD"))
    db.commit()
    db.refresh(account)
    response.headers["Cache-Control"] = "no-store, private"
    response.headers["Pragma"] = "no-cache"
    return _session_response(raw_token, expires_at, account)


@router.post("/firebase/exchange", response_model=SharedSessionResponse)
def firebase_exchange(payload: FirebaseExchangeRequest, response: Response, db: Annotated[Session, Depends(get_db)]) -> SharedSessionResponse:
    """Exchange a verified Firebase ID token for a canonical KDA session."""
    claims, uid, email, issuer = _verified_firebase_identity(payload.id_token.get_secret_value())
    project_id = get_settings().firebase_project_id

    link = db.scalar(select(IdentityProviderLink).where(IdentityProviderLink.provider == "firebase", IdentityProviderLink.issuer == issuer, IdentityProviderLink.provider_subject == uid))
    now = datetime.now(UTC)
    if link is not None:
        account = db.get(UserAccount, link.user_account_id)
        if account is None or account.status != AccountStatus.ACTIVE:
            raise HTTPException(status_code=403, detail={"code": "account_unavailable"})
        if account.email and account.email.lower() != email:
            raise HTTPException(status_code=409, detail={"code": "identity_email_change_requires_reconciliation"})
    else:
        existing = db.scalar(select(UserAccount).where(func.lower(UserAccount.email) == email))
        if existing is not None:
            raise HTTPException(status_code=409, detail={"code": "identity_link_required", "message": "Sign in to the existing KDA account, then prove both identities with POST /api/v1/auth/firebase/link."})
        display_name = str(claims.get("name") or email.split("@", 1)[0]).strip()[:160]
        if len(display_name) < 2:
            display_name = "KDA Contributor"
        account = UserAccount(email=email, display_name=display_name, role=AccountRole.CONTRIBUTOR, contributor_level=0, status=AccountStatus.ACTIVE, email_verified_at=now)
        db.add(account)
        try:
            db.flush()
            db.add(IdentityProviderLink(user_account_id=account.id, provider="firebase", issuer=issuer, provider_subject=uid, verification_method="FIREBASE_ADMIN_ID_TOKEN", provenance={"project_id": project_id, "email_verified": True}))
            db.add(AuditEvent(actor_type="SYSTEM", action="IDENTITY_PROVIDER_LINKED", resource_type="USER_ACCOUNT", resource_id=str(account.id), event_metadata={"provider": "firebase", "issuer": issuer, "provider_subject": uid, "verification_method": "FIREBASE_ADMIN_ID_TOKEN"}))
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail={"code": "identity_link_conflict"}) from exc

    raw_token = create_session_token()
    expires_at = now + timedelta(hours=SESSION_HOURS)
    db.add(UserSession(user_account_id=account.id, token_hash=hash_session_token(raw_token), expires_at=expires_at, auth_strength="FIREBASE_ID_TOKEN"))
    try:
        db.commit()
        db.refresh(account)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail={"code": "identity_link_conflict"}) from exc
    response.headers["Cache-Control"] = "no-store, private"
    response.headers["Pragma"] = "no-cache"
    return _session_response(raw_token, expires_at, account)


@router.post("/firebase/link")
def link_firebase_identity(
    payload: FirebaseExchangeRequest,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    identity: tuple[UserAccount, UserSession] = Depends(get_current_session),
) -> dict[str, str | bool]:
    """Link a verified Firebase UID only after canonical-session proof."""
    account, session = identity
    if account.role in {AccountRole.ADMIN, AccountRole.SUPER_ADMIN}:
        verified_at = session.mfa_authenticated_at
        if verified_at is not None and verified_at.tzinfo is None:
            verified_at = verified_at.replace(tzinfo=UTC)
        if verified_at is None or verified_at < datetime.now(UTC) - timedelta(minutes=10):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": "mfa_step_up_required"},
            )

    _, uid, email, issuer = _verified_firebase_identity(payload.id_token.get_secret_value())
    project_id = get_settings().firebase_project_id
    if not account.email or account.email.lower() != email:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "identity_email_mismatch"},
        )

    existing = db.scalar(
        select(IdentityProviderLink).where(
            IdentityProviderLink.provider == "firebase",
            IdentityProviderLink.issuer == issuer,
            IdentityProviderLink.provider_subject == uid,
        )
    )
    if existing is not None:
        if existing.user_account_id == account.id:
            response.headers["Cache-Control"] = "no-store, private"
            return {"linked": True, "already_linked": True, "account_id": str(account.id)}
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "identity_already_linked"},
        )

    db.add(
        IdentityProviderLink(
            user_account_id=account.id,
            provider="firebase",
            issuer=issuer,
            provider_subject=uid,
            linked_by=str(account.id),
            verification_method="CANONICAL_SESSION+FIREBASE_ADMIN_ID_TOKEN",
            provenance={"project_id": project_id, "email_verified": True},
        )
    )
    db.add(
        AuditEvent(
            actor_type="USER_ACCOUNT",
            actor_id=str(account.id),
            action="IDENTITY_PROVIDER_LINKED",
            resource_type="USER_ACCOUNT",
            resource_id=str(account.id),
            event_metadata={
                "provider": "firebase",
                "issuer": issuer,
                "provider_subject": uid,
                "verification_method": "CANONICAL_SESSION+FIREBASE_ADMIN_ID_TOKEN",
            },
        )
    )
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "identity_already_linked"},
        ) from exc

    response.headers["Cache-Control"] = "no-store, private"
    return {"linked": True, "already_linked": False, "account_id": str(account.id)}


@router.get("/me", response_model=CurrentAccountResponse)
def me(response: Response, identity: tuple[UserAccount, UserSession] = Depends(get_current_session)) -> CurrentAccountResponse:
    response.headers["Cache-Control"] = "no-store, private"
    response.headers["Pragma"] = "no-cache"
    account, session = identity
    permissions = ROLE_PERMISSIONS.get(account.role, frozenset())
    if account.role in {AccountRole.ADMIN, AccountRole.SUPER_ADMIN} and session.mfa_authenticated_at is None:
        permissions = frozenset({Permission.CONTRIBUTE})
    return CurrentAccountResponse(account=AccountProfile.model_validate(account), permissions=sorted(permission.value for permission in permissions))


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(response: Response, account: CurrentAccount, db: Annotated[Session, Depends(get_db)], authorization: Annotated[str | None, Header()] = None) -> Response:
    raw_token = authorization.removeprefix("Bearer ").strip() if authorization else ""
    session = db.scalar(select(UserSession).where(UserSession.user_account_id == account.id, UserSession.token_hash == hash_session_token(raw_token), UserSession.revoked_at.is_(None)))
    if session is not None:
        session.revoked_at = datetime.now(UTC)
        db.commit()
    response.headers["Cache-Control"] = "no-store, private"
    response.status_code = status.HTTP_204_NO_CONTENT
    return response
