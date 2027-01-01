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


def error_responses(descriptions: dict[int, str]) -> dict[int | str, dict[str, object]]:
    """OpenAPI `responses` entries for errors a route can return, all using ErrorResponse."""
    return {
        status_code: {"model": ErrorResponse, "description": description}
        for status_code, description in descriptions.items()
    }


# Every /api/v1 route can fail unexpectedly. Validation errors (422) are documented by
# app.api.openapi only on routes that take input.
ERROR_RESPONSES = error_responses({500: "Unexpected server error."})
