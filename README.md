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
