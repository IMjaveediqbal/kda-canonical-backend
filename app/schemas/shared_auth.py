from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, SecretStr

from app.models import AccountRole


class PublicRegistrationRequest(BaseModel):
    email: EmailStr
    username: str | None = Field(default=None, min_length=3, max_length=100, pattern=r"^[A-Za-z0-9_.-]+$")
    display_name: str = Field(min_length=2, max_length=160)
    password: SecretStr = Field(min_length=12, max_length=256)


class SharedLoginRequest(BaseModel):
    identifier: str = Field(min_length=3, max_length=320)
    password: SecretStr = Field(min_length=1, max_length=256)


class AccountProfile(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    email: EmailStr | None
    username: str | None
    display_name: str | None
    role: AccountRole
    contributor_level: int
    mfa_enabled: bool


class SharedSessionResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_at: datetime
    account: AccountProfile
    permissions: list[str]


class CurrentAccountResponse(BaseModel):
    account: AccountProfile
    permissions: list[str]
