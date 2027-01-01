from pydantic import BaseModel, ConfigDict, Field


class ErrorBody(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    code: str = Field(description="Stable, machine-readable error code, e.g. invalid_credentials.")
    message: str = Field(description="Safe, human-readable explanation.")
    request_id: str = Field(alias="requestId", description="Correlation ID; also in X-Request-ID.")


class ErrorResponse(BaseModel):
    """Every error response body, as defined by the API contract's ErrorResponse."""

    model_config = ConfigDict(extra="forbid")

    error: ErrorBody


ERROR_RESPONSES: dict[int | str, dict[str, object]] = {
    422: {"model": ErrorResponse, "description": "The request failed validation."},
    500: {"model": ErrorResponse, "description": "Unexpected server error."},
}
