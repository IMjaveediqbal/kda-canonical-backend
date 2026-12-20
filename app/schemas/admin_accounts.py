from pydantic import BaseModel, Field

from app.models import AccountRole


class AccountRoleChangeRequest(BaseModel):
    role: AccountRole
    reason: str = Field(min_length=5, max_length=1000)
