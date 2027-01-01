"""Turn FastAPI's generated OpenAPI document into a stable contract for the three clients.

The committed copy lives in docs/api/openapi.json (see scripts/export_openapi.py), and
tests/test_openapi_contract.py fails whenever the code and that file disagree.
"""

import re
from typing import Any

from fastapi import FastAPI
from fastapi.routing import APIRoute

ERROR_RESPONSE_REF = "#/components/schemas/ErrorResponse"
_FASTAPI_VALIDATION_SCHEMAS = ("HTTPValidationError", "ValidationError")


def operation_id(route: APIRoute) -> str:
    """Router tag plus function name in camelCase, e.g. adminAuthLogin.

    Generated clients name their methods after operation IDs, so they must not change when a
    path or HTTP method does, which FastAPI's default (login_api_v1_admin_auth_login_post) does.
    """
    words = re.split(r"[^A-Za-z0-9]+", " ".join([*map(str, route.tags[:1]), route.name]))
    words = [word for word in words if word]
    return words[0].lower() + "".join(word[:1].upper() + word[1:] for word in words[1:])


def install_openapi(app: FastAPI) -> None:
    """Document validation failures with the shared ErrorResponse, which is what they return."""
    generate = app.openapi

    def contract() -> dict[str, Any]:
        if app.openapi_schema:
            return app.openapi_schema
        schema = generate()
        for path_item in schema.get("paths", {}).values():
            for operation in path_item.values():
                responses = operation.get("responses", {})
                if "422" in responses:
                    responses["422"] = {
                        "description": "The request failed validation.",
                        "content": {"application/json": {"schema": {"$ref": ERROR_RESPONSE_REF}}},
                    }
        component_schemas = schema.get("components", {}).get("schemas", {})
        for name in _FASTAPI_VALIDATION_SCHEMAS:
            component_schemas.pop(name, None)
        app.openapi_schema = schema
        return schema

    app.openapi = contract  # type: ignore[method-assign]
