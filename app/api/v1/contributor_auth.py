from datetime import datetime, timedelta, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Response, status
from firebase_admin.exceptions import FirebaseError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db import get_db
from app.firebase_identity import verify_firebase_id_token
from app.identity_models import ContributorAccount, ContributorRole, ContributorSession
from app.models import Contributor
from app.schemas.contributor_auth import (
    ContributorIdentity,
    ContributorMeResponse,
    ContributorSessionResponse,
    FirebaseExchangeRequest,
)
from app.security import create_session_token, hash_session_token

router = APIRouter(prefix="/auth", tags=["contributor-auth"])
SESSION_HOURS = 12


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail={"code": "invalid_identity_token", "message": "A valid Firebase sign-in is required"},
        headers={"WWW-Authenticate": "Bearer"},
    )


def _session_is_valid(session: ContributorSession | None, account: ContributorAccount | None) -> bool:
    if session is None or account is None or account.is_suspended or session.revoked_at is not None:
        return False
    expiry = session.expires_at
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    return expiry > datetime.now(timezone.utc)


def _current_contributor(
    authorization: Annotated[str | None, Header()] = None,
    db: Session = Depends(get_db),
) -> tuple[Contributor, ContributorAccount, ContributorSession]:
    if not authorization or not authorization.startswith("Bearer "):
        raise _unauthorized()
    raw_token = authorization.removeprefix("Bearer ").strip()
    if not raw_token or len(raw_token) > 256:
        raise _unauthorized()
    session = db.scalar(
        select(ContributorSession).where(
            ContributorSession.token_hash == hash_session_token(raw_token)
        )
    )
    if session is None:
        raise _unauthorized()
    contributor = db.get(Contributor, session.contributor_id)
    account = db.get(ContributorAccount, session.contributor_id)
    if contributor is None or not contributor.is_active or not _session_is_valid(session, account):
        raise _unauthorized()
    return contributor, account, session


def _identity(contributor: Contributor, account: ContributorAccount) -> ContributorIdentity:
    return ContributorIdentity(
        id=contributor.id,
        display_name=contributor.display_name,
        role=account.role.value,
        contributor_level=account.contributor_level,
    )


@router.post("/firebase/exchange", response_model=ContributorSessionResponse)
def exchange_firebase_token(
    payload: FirebaseExchangeRequest,
    response: Response,
    db: Session = Depends(get_db),
) -> ContributorSessionResponse:
    try:
        claims = verify_firebase_id_token(payload.id_token)
    except (FirebaseError, ValueError) as exc:
        raise _unauthorized() from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=503,
            detail={"code": "identity_verification_unavailable"},
        ) from exc

    subject = claims.get("uid")
    if not isinstance(subject, str) or not subject or len(subject) > 255:
        raise _unauthorized()
    display_name = claims.get("name")
    if not isinstance(display_name, str):
        display_name = None

    contributor = db.scalar(
        select(Contributor).where(
            Contributor.identity_provider == "firebase",
            Contributor.provider_subject == subject,
        )
    )
    if contributor is None:
        contributor = Contributor(
            identity_provider="firebase",
            provider_subject=subject,
            display_name=display_name,
            is_active=True,
        )
        db.add(contributor)
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            contributor = db.scalar(
                select(Contributor).where(
                    Contributor.identity_provider == "firebase",
                    Contributor.provider_subject == subject,
                )
            )
            if contributor is None:
                raise HTTPException(status_code=409, detail={"code": "identity_creation_conflict"})
    elif display_name and contributor.display_name != display_name:
        contributor.display_name = display_name

    account = db.get(ContributorAccount, contributor.id)
    if account is None:
        account = ContributorAccount(
            contributor_id=contributor.id,
            role=ContributorRole.CONTRIBUTOR,
            contributor_level=0,
            is_suspended=False,
        )
        db.add(account)
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            contributor = db.scalar(
                select(Contributor).where(
                    Contributor.identity_provider == "firebase",
                    Contributor.provider_subject == subject,
                )
            )
            account = db.get(ContributorAccount, contributor.id) if contributor else None
            if contributor is None or account is None:
                raise HTTPException(status_code=409, detail={"code": "account_creation_conflict"})
    if not contributor.is_active or account.is_suspended:
        raise HTTPException(status_code=403, detail={"code": "account_unavailable"})

    raw_token = create_session_token()
    expires_at = datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)
    db.add(
        ContributorSession(
            contributor_id=contributor.id,
            token_hash=hash_session_token(raw_token),
            expires_at=expires_at,
        )
    )
    db.commit()
    response.headers["Cache-Control"] = "no-store, private"
    response.headers["Pragma"] = "no-cache"
    return ContributorSessionResponse(
        access_token=raw_token,
        expires_at=expires_at,
        contributor=_identity(contributor, account),
        email=claims.get("email") if isinstance(claims.get("email"), str) else None,
        email_verified=claims.get("email_verified") is True,
    )


@router.get("/me", response_model=ContributorMeResponse)
def me(
    response: Response,
    identity: tuple[Contributor, ContributorAccount, ContributorSession] = Depends(_current_contributor),
) -> ContributorMeResponse:
    response.headers["Cache-Control"] = "no-store, private"
    response.headers["Pragma"] = "no-cache"
    return ContributorMeResponse(
        id=identity[0].id,
        display_name=identity[0].display_name,
        role=identity[1].role.value,
        contributor_level=identity[1].contributor_level,
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    response: Response,
    identity: tuple[Contributor, ContributorAccount, ContributorSession] = Depends(_current_contributor),
    db: Session = Depends(get_db),
) -> Response:
    identity[2].revoked_at = datetime.now(timezone.utc)
    db.commit()
    response.headers["Cache-Control"] = "no-store, private"
    return response
