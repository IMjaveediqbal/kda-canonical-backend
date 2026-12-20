from functools import lru_cache
from typing import Any

import firebase_admin
from firebase_admin import auth

from app.core.config import get_settings


@lru_cache
def _firebase_app() -> firebase_admin.App:
    settings = get_settings()
    if not settings.firebase_project_id:
        raise RuntimeError("FIREBASE_PROJECT_ID must be configured for identity verification")
    options = {"projectId": settings.firebase_project_id}
    try:
        return firebase_admin.get_app()
    except ValueError:
        return firebase_admin.initialize_app(options=options)


def verify_firebase_id_token(id_token: str) -> dict[str, Any]:
    """Verify signature, issuer, audience, expiry and revocation with Firebase Admin."""
    if not id_token or len(id_token) > 8192:
        raise ValueError("Invalid Firebase ID token")
    try:
        app = _firebase_app()
    except Exception as exc:
        raise RuntimeError("Firebase Admin credentials are unavailable") from exc
    return auth.verify_id_token(id_token, app=app, check_revoked=True)
