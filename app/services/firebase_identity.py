"""Firebase ID-token verification for the staged canonical identity migration."""

from __future__ import annotations

from functools import lru_cache
from typing import Any

from firebase_admin import auth, credentials, get_app, initialize_app

from app.core.config import get_settings


@lru_cache(maxsize=1)
def _firebase_app():
    project_id = get_settings().firebase_project_id
    if not project_id:
        raise RuntimeError("FIREBASE_PROJECT_ID is not configured")
    try:
        app = get_app()
    except ValueError:
        # Uses Application Default Credentials in the server environment.
        app = initialize_app(
            credential=credentials.ApplicationDefault(),
            options={"projectId": project_id},
        )
    if app.project_id != project_id:
        raise RuntimeError("Firebase Admin credentials target a different project")
    return app


def verify_firebase_id_token(id_token: str) -> dict[str, Any]:
    """Verify signature, audience, expiry and revocation using Firebase Admin."""
    project_id = get_settings().firebase_project_id
    if not project_id:
        raise RuntimeError("FIREBASE_PROJECT_ID is not configured")
    claims = auth.verify_id_token(id_token, app=_firebase_app(), check_revoked=True)
    expected_issuer = f"https://securetoken.google.com/{project_id}"
    if claims.get("aud") != project_id or claims.get("iss") != expected_issuer:
        raise ValueError("Firebase token issuer or audience does not match this project")
    if not claims.get("sub") or claims.get("sub") != claims.get("uid"):
        raise ValueError("Firebase token subject is invalid")
    if claims.get("email_verified") is not True:
        raise ValueError("Firebase email address is not verified")
    if not claims.get("email"):
        raise ValueError("Firebase token does not contain an email address")
    return claims
