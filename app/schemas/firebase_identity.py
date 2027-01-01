from pydantic import BaseModel, Field, SecretStr


class FirebaseExchangeRequest(BaseModel):
    id_token: SecretStr = Field(min_length=100, max_length=16_384)
