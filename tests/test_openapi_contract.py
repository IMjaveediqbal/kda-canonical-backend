import importlib.util
import re
from pathlib import Path

from app.main import app

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("export_openapi", ROOT / "scripts/export_openapi.py")
assert _spec and _spec.loader
export_openapi = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(export_openapi)

ERROR_REF = "#/components/schemas/ErrorResponse"


def operations():
    for path, path_item in app.openapi()["paths"].items():
        for method, operation in path_item.items():
            yield path, method, operation


def test_committed_contract_matches_the_code() -> None:
    committed = export_openapi.CONTRACT_PATH.read_text(encoding="utf-8")
    assert committed == export_openapi.render_contract(), (
        "docs/api/openapi.json is out of date. Run: python scripts/export_openapi.py"
    )


def test_operation_ids_are_stable_camel_case_names() -> None:
    ids = [operation["operationId"] for _, _, operation in operations()]
    assert len(ids) == len(set(ids))
    for operation_id in ids:
        assert re.fullmatch(r"[a-z][A-Za-z0-9]*", operation_id), operation_id
    assert "adminAuthLogin" in ids
    assert "healthLive" in ids


def test_every_route_is_versioned() -> None:
    assert all(path.startswith("/api/v1/") for path, _, _ in operations())


def test_every_error_response_uses_the_shared_envelope() -> None:
    schema = app.openapi()
    assert "HTTPValidationError" not in schema["components"]["schemas"]
    for path, method, operation in operations():
        responses = operation["responses"]
        assert "500" in responses, (method, path)
        for status_code, response in responses.items():
            if int(status_code) >= 400:
                ref = response["content"]["application/json"]["schema"]["$ref"]
                assert ref == ERROR_REF, (method, path, status_code)


def test_validation_errors_are_documented_only_where_there_is_input() -> None:
    by_id = {operation["operationId"]: operation for _, _, operation in operations()}
    assert "422" in by_id["adminAuthLogin"]["responses"]
    assert "422" not in by_id["healthLive"]["responses"]


def test_documented_auth_errors_match_what_the_routes_return() -> None:
    by_id = {operation["operationId"]: operation for _, _, operation in operations()}
    assert {"401", "429", "503"} <= set(by_id["adminAuthLogin"]["responses"])
    assert "401" in by_id["adminAuthMe"]["responses"]
    assert "401" in by_id["adminAuthLogout"]["responses"]
    assert "503" in by_id["healthReady"]["responses"]
