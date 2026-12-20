from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class FirebaseExchangeRequest(BaseModel):
    id_token: str = Field(min_length=1, max_length=8192)


class ContributorIdentity(BaseModel):
    id: UUID
    display_name: str | None
    role: str
    contributor_level: int


class ContributorSessionResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_at: datetime
    contributor: ContributorIdentity
    email: str | None = None
    email_verified: bool = False


class ContributorMeResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    display_name: str | None
    role: str
    contributor_level: int
