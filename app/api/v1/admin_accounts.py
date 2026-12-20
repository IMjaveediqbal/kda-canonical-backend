from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Response, status
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_session
from app.db import get_db
from app.models import UserAccount, UserSession
from app.schemas.admin_accounts import AccountRoleChangeRequest
from app.schemas.shared_auth import AccountProfile
from app.services.account_management import AccountManagementError, change_account_role

router = APIRouter(prefix="/admin/accounts", tags=["admin-accounts"])


@router.patch("/{target_id}/role", response_model=AccountProfile)
def update_account_role(
    target_id: UUID,
    payload: AccountRoleChangeRequest,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    identity: tuple[UserAccount, UserSession] = Depends(get_current_session),
    request_id: Annotated[str | None, Header(alias="X-Request-ID")] = None,
) -> AccountProfile:
    actor, session = identity
    try:
        target = change_account_role(
            db,
            actor_id=actor.id,
            target_id=target_id,
            actor_session_id=session.id,
            requested_role=payload.role,
            reason=payload.reason,
            request_id=request_id,
        )
    except AccountManagementError as exc:
        message = str(exc)
        if "not found" in message:
            error_status = status.HTTP_404_NOT_FOUND
            code = "account_not_found"
        elif "reason" in message:
            error_status = status.HTTP_422_UNPROCESSABLE_ENTITY
            code = "invalid_role_change_reason"
        else:
            error_status = status.HTTP_403_FORBIDDEN
            code = "role_change_not_permitted"
        raise HTTPException(
            status_code=error_status,
            detail={"code": code, "message": message},
        ) from exc

    response.headers["Cache-Control"] = "no-store, private"
    response.headers["Pragma"] = "no-cache"
    return AccountProfile.model_validate(target)
