"""Request correlation and the common error envelope for every API response.

The API contract (Kd-admin-panel docs/api/openapi-v1.yaml, ErrorResponse) requires every error
body to be exactly {"error": {"code", "message", "requestId"}} and every request to be traceable
by a correlation ID. Handlers here never return stack traces and never echo request input, so a
rejected password or token cannot come back in an error body.
"""

import logging
import re
import uuid
from contextvars import ContextVar
from http import HTTPStatus
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

REQUEST_ID_HEADER = "X-Request-ID"
# Accept a caller's ID only if it is plainly an identifier, so it is safe in headers and logs.
_SAFE_REQUEST_ID = re.compile(r"[A-Za-z0-9._:-]{8,128}")
_MAX_VALIDATION_PROBLEMS = 5

_request_id: ContextVar[str | None] = ContextVar("request_id", default=None)
logger = logging.getLogger(__name__)

_CODES_BY_STATUS = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    415: "unsupported_media_type",
    422: "validation_failed",
    429: "rate_limited",
    500: "internal_error",
    503: "service_unavailable",
}


def current_request_id() -> str | None:
    """The correlation ID of the request being handled, for logging and audit records."""
    return _request_id.get()


class RequestIdMiddleware:
    """Adopt a well-formed incoming X-Request-ID or mint a UUID, and echo it on the response."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        incoming = next(
            (value.decode("latin-1") for name, value in scope["headers"] if name == b"x-request-id"),
            None,
        )
        request_id = (
            incoming if incoming and _SAFE_REQUEST_ID.fullmatch(incoming) else str(uuid.uuid4())
        )
        scope.setdefault("state", {})["request_id"] = request_id
        encoded = request_id.encode("latin-1")

        async def send_with_request_id(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = [
                    (name, value)
                    for name, value in message.get("headers", [])
                    if name.lower() != b"x-request-id"
                ]
                headers.append((b"x-request-id", encoded))
                message["headers"] = headers
            await send(message)

        token = _request_id.set(request_id)
        try:
            await self.app(scope, receive, send_with_request_id)
        finally:
            _request_id.reset(token)


def _request_id_for(request: Request) -> str:
    # Unhandled errors are answered outside RequestIdMiddleware, so read the ID from the scope.
    return getattr(request.state, "request_id", None) or str(uuid.uuid4())


def error_response(
    request: Request,
    status_code: int,
    code: str,
    message: str,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    request_id = _request_id_for(request)
    return JSONResponse(
        status_code=status_code,
        content={"error": {"code": code, "message": message, "requestId": request_id}},
        headers={**(headers or {}), REQUEST_ID_HEADER: request_id},
    )


def _status_code_name(status_code: int) -> str:
    if status_code in _CODES_BY_STATUS:
        return _CODES_BY_STATUS[status_code]
    try:
        return HTTPStatus(status_code).phrase.lower().replace(" ", "_").replace("-", "_")
    except ValueError:
        return "internal_error" if status_code >= 500 else "request_failed"


def _status_message(status_code: int) -> str:
    try:
        return HTTPStatus(status_code).phrase
    except ValueError:
        return "The request failed."


async def _handle_http_exception(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, StarletteHTTPException)
    detail: Any = exc.detail
    code = _status_code_name(exc.status_code)
    message = _status_message(exc.status_code)
    if isinstance(detail, dict):
        # Routes raise detail={"code": ..., "message": ...}; other keys are not part of the
        # contract's error shape and are dropped.
        if isinstance(detail.get("code"), str) and detail["code"]:
            code = detail["code"]
        if isinstance(detail.get("message"), str) and detail["message"]:
            message = detail["message"]
    elif isinstance(detail, str) and detail:
        message = detail
    return error_response(request, exc.status_code, code, message, exc.headers)


async def _handle_validation_error(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, RequestValidationError)
    problems = []
    for error in exc.errors()[:_MAX_VALIDATION_PROBLEMS]:
        # Only the field path and Pydantic's message are used: never the rejected input.
        location = ".".join(str(part) for part in error.get("loc", ()) if part != "body")
        problems.append(f"{location or 'request'}: {error.get('msg', 'invalid value')}")
    message = "The request is invalid."
    if problems:
        message += " " + "; ".join(problems)
    return error_response(request, 422, "validation_failed", message)


async def _handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
    request_id = _request_id_for(request)
    logger.error("Unhandled error while serving request %s", request_id, exc_info=exc)
    return error_response(request, 500, "internal_error", "An unexpected error occurred.")


def install_error_handling(app: FastAPI) -> None:
    app.add_middleware(RequestIdMiddleware)
    app.add_exception_handler(StarletteHTTPException, _handle_http_exception)
    app.add_exception_handler(RequestValidationError, _handle_validation_error)
    app.add_exception_handler(Exception, _handle_unexpected_error)
