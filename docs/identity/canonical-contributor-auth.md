# Canonical Contributor Authentication

## Decision

Firebase Authentication remains the credential provider during the staged migration. Android, KD Website, and the separate Admin Panel must use the same Firebase project and sign-in account. The canonical backend verifies Firebase ID tokens server-side and issues its own short-lived opaque API session.

This is a first integration stage, not a completed cross-application rollout. Existing Website Prisma accounts are not automatically linked, merged, or migrated by this API.

## Endpoints

- `POST /api/v1/auth/firebase/exchange`: accepts a Firebase ID token, verifies it with Firebase Admin (including revocation), creates or finds the Firebase UID contributor, and issues a 12-hour opaque bearer session.
- `GET /api/v1/auth/me`: returns the canonical contributor identity and backend-controlled role/level.
- `POST /api/v1/auth/logout`: revokes the current backend session.

The API stores only SHA-256 hashes of opaque session tokens. Firebase ID tokens and raw session tokens are never persisted.

## Authorization defaults

A newly provisioned account is always `CONTRIBUTOR`, contributor level `0`, and not suspended. Roles are separate from contributor level. This PR adds no public role-promotion endpoint. Promotion and suspension must be implemented as audited, privileged server-side operations; clients cannot submit a role or level during registration or token exchange.

## Required configuration

Set `FIREBASE_PROJECT_ID` to the exact Firebase project used by the trusted KDA clients. The backend must have Google Application Default Credentials (or its deployment's managed Firebase Admin credentials) with permission to verify Firebase tokens. Never place a service-account private key in browser or Android builds.

## Rollout gates

1. Deploy the additive migration in a disposable/staging database and verify rollback.
2. Configure Firebase Admin credentials and project ID in a protected environment.
3. Run integration tests using Firebase Auth emulator-issued tokens or controlled test fixtures.
4. Integrate Website and Android clients to sign in through the same Firebase project and exchange ID tokens.
5. Implement verified legacy Website account linking separately. Email equality is not proof of account ownership.
6. Keep Android Room/outbox and local audio untouched. Never delete local audio before durable server verification and local receipt persistence.
7. Add audited role-management workflows and MFA before enabling privileged production access.

No production database or user account is changed by this source-code PR.
