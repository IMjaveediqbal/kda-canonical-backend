# KDA Canonical Backend

The canonical, versioned backend shared by KDA Android, KD Website, and KDA Admin Panel.

**Status:** foundation implementation in progress. This repository is not production-ready.

## Architecture

- FastAPI modular monolith exposing the versioned `/api/v1` API.
- PostgreSQL is the authoritative store for structured records.
- Private object storage is the future home for verified audio objects; audio bytes are not stored in PostgreSQL.
- Android remains offline-first. Local Room/outbox and app-private audio remain authoritative on-device until a server receipt is durably persisted locally.
- Firebase remains in place during the staged migration. No big-bang cutover.
- Website and Admin Panel must call the API; they must never connect directly to PostgreSQL, Firebase production resources, or object storage.

## Non-negotiable audio retention rule

**Never delete local audio until server verification and local sync confirmation.**

A contribution may only be considered synced after the server has verified the uploaded object's byte size and SHA-256, durably committed contribution and consent metadata, issued a durable receipt, and the Android client has persisted that receipt and synced state in Room.

## Initial stack

- Python 3.12+
- FastAPI
- SQLAlchemy 2.x
- Alembic migrations
- PostgreSQL
- Pydantic Settings
- Pytest
- Docker Compose for local development

## Local development

1. Copy `.env.example` to `.env` and adjust values if needed.
2. Start PostgreSQL: `docker compose up -d db`
3. Create a virtual environment and install: `python -m pip install -e ".[dev]"`
4. Run the API: `uvicorn app.main:app --reload`
5. Open API docs at `http://localhost:8000/docs`.

The initial health endpoints are:
- `GET /api/v1/health/live`
- `GET /api/v1/health/ready`

Readiness checks the configured database connection. Liveness does not depend on PostgreSQL.

### Tests

`pytest` runs the unit tests anywhere. The PostgreSQL tests (sign-in, sessions, the login rate limit) need a disposable database whose name contains `test`. Otherwise they are skipped locally; CI always runs them.

```bash
docker compose up -d db
docker compose exec db createdb -U kda kda_test
KDA_TEST_DATABASE_URL=postgresql+psycopg://kda:kda_local_dev_only@localhost:5432/kda_test pytest
```

The tests build the schema with the real Alembic migrations, and each test runs in a transaction that is rolled back. CI also applies every migration to PostgreSQL, runs `alembic check` (the models and migrations must agree), and rolls everything back and re-applies it.

## API contract

[`docs/api/openapi.json`](docs/api/openapi.json) is the OpenAPI 3.1 contract for KDA Android, KD Website and the Admin Panel. It is generated from the code, so it always describes what the backend really does:

- After changing a route or schema, run `python scripts/export_openapi.py` and commit the updated file. CI fails if you forget.
- Operation IDs are the router tag plus the function name in camelCase (`adminAuthLogin`), so generated clients keep stable method names.
- Every response carries an `X-Request-ID` header. Every error body is `{"error": {"code", "message", "requestId"}}`, with a stable machine-readable `code`.

## Shared identity and RBAC status

The accepted target is one logical KDA account and one credential authority across Android, KD Website, and KDA Admin Panel. A contributor promoted to a privileged role must keep the same canonical account ID, username/email, password, contribution history, and consent history. Contributor progression level is separate from the security role and never grants permissions automatically.

The current repository still contains transitional Contributor and AdminUser/AdminSession models. The separate AdminUser login endpoint is a foundation only; it is not the target identity architecture and must not become a second permanent staff account system. Production Admin Panel login remains fail-closed until shared identity/session exchange, account-link migration, MFA, and authorization tests are implemented.

See docs/architecture/shared-identity-rbac.md for the accepted target and safe migration requirements.

## Security and deployment

- Keep secrets out of Git. Use environment variables or a managed secret store.
- Use HTTPS in deployed environments.
- Do not expose database or object-storage credentials to browser clients.
- Admin and Super Admin authorization must be enforced by the backend, not merely by UI visibility.
- Admin sessions use random bearer credentials; only SHA-256 token hashes are persisted, with an eight-hour expiry and server-side revocation.
- MFA and a shared identity/session exchange are required before production admin access.
- Production migrations must be reviewed and run as a controlled deployment step.

## Planned modules

Identity and admin authorization; contributors; consent; contributions; audio ingestion and integrity; sync receipts; validation; curated dataset; releases/exports; audit and telemetry.

## Migration principles

- Firebase is transitional until parity, reconciliation, security, and rollback gates pass.
- Preserve existing Android offline capture and queued recordings throughout migration.
- Use stable IDs, idempotency keys, checksums, explicit consent evidence, and durable server receipts.
- Do not silently convert missing, stale, or inaccessible metrics into zero values.


## Current engineering audit

The initial repository audit found and corrected a broken model-test import: the admin-session test referenced `AdminSession` without importing it. Unused model/test imports were also removed. CI now compiles application, migration, and test sources and validates the Alembic chain in offline SQL mode before running tests. GitHub Actions results must be checked for the exact pushed commit before any passing status is claimed.


### Database migrations

Database schema changes are applied as an explicit deployment step; the API container does not migrate the database automatically at startup.

For local Docker Compose development, start PostgreSQL and then run:

```bash
docker compose up -d db
docker compose run --rm migrate
docker compose up -d api
```

The backend image includes `alembic.ini` and the `migrations/` directory so the one-shot migration service can execute the reviewed migration chain. In production, run the same migration command as a controlled, separately authorized deployment job before rolling out application code.


### Admin login throttling

Admin login failures are tracked in PostgreSQL so the limit is shared across API workers and restarts. Five failed attempts for the same normalized admin email within a 15-minute window trigger a 15-minute lockout; a successful password check clears that email's failure record. The API returns HTTP 429 with a Retry-After header while locked. This is an account-level control, not a substitute for edge-level IP/network rate limiting. Do not trust arbitrary forwarded-IP headers; configure network throttling at a trusted ingress before production. The login rate-limit table stores normalized admin email keys and must be included in the privacy and retention review.


## Shared contributor authentication API

The shared identity API now provides these versioned endpoints:

- `POST /api/v1/auth/register` — public registration; role and contributor level are not accepted from the client. The server always creates a `CONTRIBUTOR` at level `0`.
- `POST /api/v1/auth/login` — sign in with the same email or username and password across KDA clients. Returns a random opaque bearer token; only its SHA-256 hash is stored in PostgreSQL.
- `GET /api/v1/auth/me` — returns the authenticated canonical account and permissions, never the bearer token.
- `POST /api/v1/auth/logout` — revokes the presented session.

Shared bearer sessions currently expire after 12 hours. The API checks session expiry, revocation, and account status on every authenticated request. Role changes revoke the target account's existing sessions, so the promoted user signs in again with the same credentials to receive the updated role.

Legacy bcrypt credentials are verified and upgraded to Argon2id after a successful login, without changing the user's password. Public signup creates Argon2id hashes. Password hashes and raw session tokens are never returned in account responses.

Admin and Super Admin accounts can authenticate through the same endpoint, but the login response does not expose privileged permissions until a recent MFA step-up exists on the session. The Admin Panel permission dependency independently enforces recent MFA on the backend. TOTP enrollment, verification, session step-up, encrypted secret storage, and single-use recovery codes are implemented. The encryption key must be supplied through `MFA_ENCRYPTION_KEY` and managed as a deployment secret. One-time browser authorization-code exchange, Admin Panel BFF cookies/CSRF, and legacy identity reconciliation are still not implemented. Production Admin Panel access must remain disabled until those controls are complete and reviewed.


### Multi-factor authentication API

- `POST /api/v1/auth/mfa/enroll` — create a short-lived TOTP enrollment secret and provisioning URI. The response is non-cacheable; display the QR/provisioning information only once.
- `POST /api/v1/auth/mfa/verify-enrollment` — verify the authenticator code, enable MFA, and return ten one-time recovery codes. Store those codes securely; the server stores only their hashes.
- `POST /api/v1/auth/mfa/step-up` — verify a TOTP or unused recovery code and mark the current session as MFA-authenticated for ten minutes.

TOTP secrets are encrypted at rest using Fernet. Configure a unique `MFA_ENCRYPTION_KEY` for each environment using a managed secret store. Do not commit the key, reuse the example key, or rotate it without a planned re-encryption procedure. Five failed MFA attempts lock verification for fifteen minutes. Accepted TOTP time steps are tracked to prevent code replay. MFA does not yet include device management, MFA reset/recovery support workflows, or administrative enrollment recovery; these remain rollout tasks.


### Firebase identity exchange (staged migration)

- `POST /api/v1/auth/firebase/exchange` accepts a Firebase Authentication ID token and exchanges it for a canonical KDA bearer session.
- The server verifies the token with Firebase Admin SDK using Application Default Credentials, checks revocation, and enforces the configured `FIREBASE_PROJECT_ID`, issuer, audience, UID/subject, and verified email.
- Configure `FIREBASE_PROJECT_ID` and grant the backend runtime a least-privilege Firebase Admin identity. Do not put service-account JSON or private keys in the Android app, website, repository, or client environment.
- A first-time Firebase identity with a verified email and no matching canonical account creates only a `CONTRIBUTOR` at level `0`, with a provider link and audit event.
- If the verified email already belongs to a canonical account but the Firebase UID is not linked, the endpoint returns `identity_link_required`. It never merges accounts on email equality alone.
- A linked Firebase UID continues to resolve to the same canonical account. Email changes on an already linked provider identity are blocked for manual reconciliation rather than silently rewriting the canonical account.
- The exchange creates a normal 12-hour opaque canonical session; only the SHA-256 token hash is persisted. The raw Firebase ID token is never stored or logged by this endpoint.
- This endpoint does not migrate Firebase UIDs, Room rows, queued audio, or contribution ownership. Android must retain Firebase Auth and its existing offline data ownership until a separately tested migration plan is approved.


### Verified Firebase identity linking

- `POST /api/v1/auth/firebase/link` requires an existing canonical bearer session **and** a Firebase ID token verified by Firebase Admin. Possession of either credential alone is insufficient.
- The Firebase token must belong to the configured project, be unrevoked, have a matching UID/subject and audience/issuer, and contain a verified email that matches the canonical account email.
- A Firebase UID already linked to a different canonical account is rejected. Repeating the same link is idempotent.
- Admin and Super Admin accounts must complete a recent MFA step-up before linking another identity.
- Every new link is recorded in the append-only audit trail. Linking does not change role, contributor level, canonical email, or existing contribution ownership.
- This endpoint provides a verified bridge for existing accounts; it does not perform bulk account merging or migrate Website/Android local records.


### Admin account directory and role promotion

- `GET /api/v1/admin/accounts` provides a bounded, searchable account directory with optional role/status filters and pagination.
- `PATCH /api/v1/admin/accounts/{account_id}/role` changes an existing account's security role; it never creates a new account or credential.
- Both endpoints require the backend `MANAGE_USERS` permission and a recent MFA step-up. The role-change service independently rechecks actor status, MFA enrollment/recency, target status, assignment boundaries, and self-change denial.
- Role changes require a meaningful audit reason, append an audit event, and revoke all target sessions so the new role is re-evaluated at the next sign-in.
- ADMIN cannot appoint ADMIN or SUPER_ADMIN. SUPER_ADMIN may appoint ADMIN but cannot create or replace a SUPER_ADMIN through routine promotion.
- The Admin Panel must call these APIs through its server-side BFF; browser-side role checks are never authoritative.
