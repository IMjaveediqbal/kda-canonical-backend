from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_session, require_permission
from app.db import get_db
from app.models import AccountRole, AccountStatus, UserAccount, UserSession
from app.rbac import Permission
from app.schemas.admin_accounts import AccountRoleChangeRequest, AdminAccountSummary
from app.schemas.shared_auth import AccountProfile
from app.services.account_management import AccountManagementError, change_account_role

router = APIRouter(prefix="/admin/accounts", tags=["admin-accounts"])
MANAGE_USERS = require_permission(Permission.MANAGE_USERS, require_recent_mfa=True)


@router.get("", response_model=list[AdminAccountSummary])
def list_accounts(
    db: Annotated[Session, Depends(get_db)],
    actor: Annotated[UserAccount, Depends(MANAGE_USERS)],
    query: Annotated[str | None, Query(max_length=160)] = None,
    role: AccountRole | None = None,
    account_status: Annotated[AccountStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[AdminAccountSummary]:
    statement = select(UserAccount)
    if query and query.strip():
        needle = f"%{query.strip().lower()}%"
        statement = statement.where(
            or_(
                func.lower(UserAccount.email).like(needle),
                func.lower(UserAccount.username).like(needle),
                func.lower(UserAccount.display_name).like(needle),
            )
        )
    if role is not None:
        statement = statement.where(UserAccount.role == role)
    if account_status is not None:
        statement = statement.where(UserAccount.status == account_status)
    accounts = db.scalars(
        statement.order_by(UserAccount.created_at.desc(), UserAccount.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return [AdminAccountSummary.model_validate(account) for account in accounts]


@router.patch("/{target_id}/role", response_model=AccountProfile)
def update_account_role(
    target_id: UUID,
    payload: AccountRoleChangeRequest,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    actor: Annotated[UserAccount, Depends(MANAGE_USERS)],
    identity: tuple[UserAccount, UserSession] = Depends(get_current_session),
    request_id: Annotated[str | None, Header(alias="X-Request-ID")] = None,
) -> AccountProfile:
    if actor.id != identity[0].id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "permission_denied"},
        )
    try:
        target = change_account_role(
            db,
            actor_id=actor.id,
            target_id=target_id,
            actor_session_id=identity[1].id,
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
