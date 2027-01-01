from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_session
from app.db import get_db
from app.models import UserAccount, UserSession
from app.schemas.mfa import (
    MFACodeRequest,
    MFAEnrollmentResponse,
    MFARecoveryCodesResponse,
    MFAStepUpResponse,
)
from app.services.mfa import (
    MFAConfigurationError,
    MFAError,
    begin_mfa_enrollment,
    step_up_session_with_mfa,
    verify_mfa_enrollment,
)

router = APIRouter(prefix="/auth/mfa", tags=["shared-auth-mfa"])


def _raise_mfa_error(exc: MFAError) -> None:
    code = "mfa_configuration_unavailable" if isinstance(exc, MFAConfigurationError) else "mfa_verification_failed"
    status_code = (
        status.HTTP_503_SERVICE_UNAVAILABLE
        if isinstance(exc, MFAConfigurationError)
        else status.HTTP_400_BAD_REQUEST
    )
    raise HTTPException(
        status_code=status_code,
        detail={"code": code, "message": str(exc)},
    ) from exc


@router.post("/enroll", response_model=MFAEnrollmentResponse)
def enroll(
    response: Response,
    identity: Annotated[tuple[UserAccount, UserSession], Depends(get_current_session)],
    db: Annotated[Session, Depends(get_db)],
) -> MFAEnrollmentResponse:
    account, session = identity
    try:
        result = begin_mfa_enrollment(
            # The enrollment service only mutates the authenticated account/session
            # and receives the request-scoped DB session through the dependency below.
            db=db,
            account=account,
            session=session,
        )
    except MFAError as exc:
        _raise_mfa_error(exc)
    response.headers["Cache-Control"] = "no-store, private"
    return MFAEnrollmentResponse(**result)


@router.post("/verify-enrollment", response_model=MFARecoveryCodesResponse)
def verify_enrollment(
    payload: MFACodeRequest,
    response: Response,
    identity: Annotated[tuple[UserAccount, UserSession], Depends(get_current_session)],
    db: Annotated[Session, Depends(get_db)],
) -> MFARecoveryCodesResponse:
    account, _session = identity
    try:
        codes = verify_mfa_enrollment(
            db=db,
            account_id=account.id,
            code=payload.code.get_secret_value(),
        )
    except MFAError as exc:
        _raise_mfa_error(exc)
    response.headers["Cache-Control"] = "no-store, private"
    return MFARecoveryCodesResponse(enabled=True, recovery_codes=codes)


@router.post("/step-up", response_model=MFAStepUpResponse)
def step_up(
    payload: MFACodeRequest,
    response: Response,
    identity: Annotated[tuple[UserAccount, UserSession], Depends(get_current_session)],
    db: Annotated[Session, Depends(get_db)],
) -> MFAStepUpResponse:
    account, session = identity
    try:
        authenticated_at = step_up_session_with_mfa(
            db=db,
            account=account,
            session=session,
            code=payload.code.get_secret_value(),
        )
    except MFAError as exc:
        _raise_mfa_error(exc)
    response.headers["Cache-Control"] = "no-store, private"
    return MFAStepUpResponse(
        mfa_authenticated_at=authenticated_at,
        auth_strength=session.auth_strength,
    )
