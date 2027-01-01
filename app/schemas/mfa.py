from datetime import datetime

from pydantic import BaseModel, Field, SecretStr


class MFAEnrollmentResponse(BaseModel):
    secret: str
    otpauth_uri: str
    expires_in_seconds: int


class MFACodeRequest(BaseModel):
    code: SecretStr = Field(min_length=6, max_length=64)


class MFARecoveryCodesResponse(BaseModel):
    enabled: bool
    recovery_codes: list[str]


class MFAStepUpResponse(BaseModel):
    mfa_authenticated_at: datetime
    auth_strength: str
