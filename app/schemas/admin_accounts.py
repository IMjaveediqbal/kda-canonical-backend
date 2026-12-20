from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.models import AccountRole, AccountStatus


class AccountRoleChangeRequest(BaseModel):
    role: AccountRole
    reason: str = Field(min_length=5, max_length=1000)


class AdminAccountSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    email: EmailStr | None
    username: str | None
    display_name: str | None
    role: AccountRole
    contributor_level: int
    status: AccountStatus
    mfa_enabled: bool
    created_at: datetime
