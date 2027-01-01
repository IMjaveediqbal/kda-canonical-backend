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

## Admin authentication status

The initial admin authentication API uses Argon2 password hashes and opaque random session tokens stored only as SHA-256 hashes. Sessions expire after eight hours and can be revoked. Admin accounts are not self-registered; provisioning must be performed through a controlled operator process. Production admin login is deliberately fail-closed until a real MFA challenge and shared identity/session exchange are implemented. The current login endpoint is an integration foundation, not production-ready authentication.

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
