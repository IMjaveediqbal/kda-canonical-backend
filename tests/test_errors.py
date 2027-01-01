import uuid

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from app.api.errors import current_request_id, install_error_handling
from app.main import app

client = TestClient(app)


def assert_error_envelope(response, status_code: int, code: str) -> dict:
    assert response.status_code == status_code
    body = response.json()
    assert set(body) == {"error"}
    assert set(body["error"]) == {"code", "message", "requestId"}
    assert body["error"]["code"] == code
    assert body["error"]["message"]
    assert body["error"]["requestId"] == response.headers["X-Request-ID"]
    return body["error"]


def test_every_response_carries_a_generated_request_id() -> None:
    response = client.get("/api/v1/health/live")
    assert response.status_code == 200
    assert uuid.UUID(response.headers["X-Request-ID"])


def test_a_well_formed_caller_request_id_is_kept_for_correlation() -> None:
    caller_id = "3f1c6a9e-admin-panel-request"
    response = client.get("/api/v1/does-not-exist", headers={"X-Request-ID": caller_id})
    error = assert_error_envelope(response, 404, "not_found")
    assert error["requestId"] == caller_id


def test_a_malformed_caller_request_id_is_replaced() -> None:
    for unsafe in ["short", "has spaces in it", "<script>alert(1)</script>", "x" * 129]:
        response = client.get("/api/v1/health/live", headers={"X-Request-ID": unsafe})
        assert response.headers["X-Request-ID"] != unsafe
        assert uuid.UUID(response.headers["X-Request-ID"])


def test_route_errors_keep_their_code_message_and_headers() -> None:
    response = client.get("/api/v1/admin/auth/me")
    error = assert_error_envelope(response, 401, "invalid_credentials")
    assert error["message"] == "Invalid email or password"
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_validation_errors_name_the_field_but_never_echo_the_input() -> None:
    secret = "hunter2-correct-horse-battery"
    response = client.post(
        "/api/v1/admin/auth/login", json={"email": "not-an-email", "password": secret}
    )
    error = assert_error_envelope(response, 422, "validation_failed")
    assert "email" in error["message"]
    assert secret not in response.text
    assert "input" not in response.text


def test_malformed_json_is_a_validation_error() -> None:
    response = client.post(
        "/api/v1/admin/auth/login",
        content=b"{not json",
        headers={"Content-Type": "application/json"},
    )
    assert_error_envelope(response, 422, "validation_failed")


def test_method_not_allowed_uses_the_envelope() -> None:
    response = client.delete("/api/v1/health/live")
    assert_error_envelope(response, 405, "method_not_allowed")


def test_unexpected_errors_hide_internals_but_stay_traceable() -> None:
    isolated = FastAPI()
    install_error_handling(isolated)
    seen_ids: list[str | None] = []

    @isolated.get("/boom")
    def boom() -> None:
        seen_ids.append(current_request_id())
        raise RuntimeError("database password is swordfish")

    @isolated.get("/plain-detail")
    def plain_detail() -> None:
        raise HTTPException(status_code=409, detail="Already exists")

    isolated_client = TestClient(isolated, raise_server_exceptions=False)
    response = isolated_client.get("/boom")
    error = assert_error_envelope(response, 500, "internal_error")
    assert "swordfish" not in response.text
    assert "Traceback" not in response.text
    assert seen_ids == [error["requestId"]]

    conflict = assert_error_envelope(isolated_client.get("/plain-detail"), 409, "conflict")
    assert conflict["message"] == "Already exists"


def test_openapi_documents_the_error_envelope() -> None:
    schema = app.openapi()
    responses = schema["paths"]["/api/v1/admin/auth/login"]["post"]["responses"]
    assert responses["422"]["content"]["application/json"]["schema"]["$ref"].endswith(
        "/ErrorResponse"
    )
    assert "HTTPValidationError" not in schema["components"]["schemas"]
    error_body = schema["components"]["schemas"]["ErrorBody"]
    assert set(error_body["required"]) == {"code", "message", "requestId"}
