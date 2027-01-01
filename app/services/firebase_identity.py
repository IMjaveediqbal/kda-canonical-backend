"""Firebase ID-token verification for the staged canonical identity migration."""

from __future__ import annotations

from functools import lru_cache
from typing import Any

from firebase_admin import auth, credentials, get_app, initialize_app
from firebase_admin.exceptions import FirebaseError
from google.auth.exceptions import GoogleAuthError

from app.core.config import get_settings


class FirebaseIdentityUnavailable(RuntimeError):
    """Verification could not run (configuration, credentials or network); the token was not judged."""


class FirebaseEmailNotVerified(ValueError):
    """The token is genuine, but it carries no verified email address."""


# Errors that are a verdict on the token or its user. Every other Firebase or Google auth failure
# means the backend could not check the token, which must not read to a client as "signed out".
REJECTED_TOKEN_ERRORS = (auth.InvalidIdTokenError, auth.UserNotFoundError, auth.UserDisabledError)


@lru_cache(maxsize=1)
def _firebase_app():
    project_id = get_settings().firebase_project_id
    if not project_id:
        raise FirebaseIdentityUnavailable("FIREBASE_PROJECT_ID is not configured")
    try:
        app = get_app()
    except ValueError:
        # Uses Application Default Credentials in the server environment.
        app = initialize_app(
            credential=credentials.ApplicationDefault(),
            options={"projectId": project_id},
        )
    if app.project_id != project_id:
        raise FirebaseIdentityUnavailable("Firebase Admin credentials target a different project")
    return app


def verify_firebase_id_token(id_token: str) -> dict[str, Any]:
    """Verify signature, audience, expiry and revocation using Firebase Admin.

    Raises one of REJECTED_TOKEN_ERRORS or ValueError for a token that must be refused,
    FirebaseEmailNotVerified for a genuine token without a verified email, and
    FirebaseIdentityUnavailable when the check itself could not be completed.
    """
    project_id = get_settings().firebase_project_id
    if not project_id:
        raise FirebaseIdentityUnavailable("FIREBASE_PROJECT_ID is not configured")
    try:
        claims = auth.verify_id_token(id_token, app=_firebase_app(), check_revoked=True)
    except REJECTED_TOKEN_ERRORS:
        raise
    except (FirebaseError, GoogleAuthError) as exc:
        raise FirebaseIdentityUnavailable("Firebase ID token verification is unavailable") from exc
    expected_issuer = f"https://securetoken.google.com/{project_id}"
    if claims.get("aud") != project_id or claims.get("iss") != expected_issuer:
        raise ValueError("Firebase token issuer or audience does not match this project")
    if not claims.get("sub") or claims.get("sub") != claims.get("uid"):
        raise ValueError("Firebase token subject is invalid")
    if claims.get("email_verified") is not True or not claims.get("email"):
        raise FirebaseEmailNotVerified("Firebase token has no verified email address")
    return claims
