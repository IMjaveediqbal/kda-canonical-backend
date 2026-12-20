from functools import lru_cache
from typing import Any

import firebase_admin
from firebase_admin import auth

from app.core.config import get_settings


@lru_cache
def _firebase_app() -> firebase_admin.App:
    settings = get_settings()
    options: dict[str, str] = {}
    if settings.firebase_project_id:
        options["projectId"] = settings.firebase_project_id
    try:
        return firebase_admin.get_app()
    except ValueError:
        return firebase_admin.initialize_app(options=options or None)


def verify_firebase_id_token(id_token: str) -> dict[str, Any]:
    """Verify signature, issuer, audience, expiry and revocation with Firebase Admin."""
    if not id_token or len(id_token) > 8192:
        raise ValueError("Invalid Firebase ID token")
    return auth.verify_id_token(id_token, app=_firebase_app(), check_revoked=True)
