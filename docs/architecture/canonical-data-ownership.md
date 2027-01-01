# Canonical data ownership and client integration

**Status:** approved architectural boundary; implementation and migration remain in progress.

## One authoritative structured database

The PostgreSQL database owned by this repository is the sole canonical structured data store for the KDA platform. KDA Android, KD Website, and KDA Admin Panel are independent clients of this backend. They do not own separate production copies of contributor, consent, contribution, validation, dataset, or administrative state.

Private object storage owns audio bytes. PostgreSQL owns object references, expected and verified sizes, SHA-256 values, object versions, consent references, lifecycle state, and durable synchronization receipts.

No client receives PostgreSQL credentials or object-storage provider credentials. No client may connect directly to production PostgreSQL or private object storage.

## Client responsibilities

| Client | Owns locally | Canonical operations |
|---|---|---|
| KDA Android | Offline drafts, Room outbox, app-private audio, locally persisted server receipts | Capture offline; submit through versioned API; persist verified receipt and SYNCED state transactionally |
| KD Website | Browser session/UI state and temporary request state | Server-side calls to canonical API; no independent canonical writes |
| KDA Admin Panel | Admin UI/session presentation state | Server-side calls to canonical API; privileged actions authorized and audited by backend |

The website's current Prisma database and routes are legacy transitional infrastructure, not a second canonical database. The Admin Panel's OpenAPI contract is a client integration contract, not proof that all described endpoints are implemented. Keep these limitations explicit in product status and release notes.

## Domain ownership

- **Identity:** stable internal subject IDs and explicit provider identity links. Contributor identities and administrator identities remain separate security principals. Never link by email/display name alone.
- **Authorization:** backend-enforced, deny-by-default permissions on every request. Admin and Super Admin are distinct roles. Public registration can never grant privileged roles. Production privileged access requires MFA.
- **Consent:** append-only, purpose-specific evidence with policy version, subject, capture time and method. A client boolean is not consent evidence.
- **Contributions:** stable immutable IDs, ownership, schema validation, idempotency and explicit server-controlled lifecycle transitions.
- **Media and Sync:** scoped upload sessions; server-side byte-size and SHA-256 verification; durable receipts; idempotent completion and recovery. Upload completion or object existence alone never means SYNCED.
- **Curation:** immutable source submissions and curated revisions with provenance. Corrections create revisions rather than rewriting source evidence.
- **Audit and jobs:** append-only audit events and transactional outbox records for durable asynchronous work.

## API contract

- All client operations use HTTPS and versioned paths under `/api/v1`.
- OpenAPI 3.1 is the machine-readable contract. A documented endpoint is not considered implemented until a route, authorization policy, schema, and contract test exist.
- Every response carries a request/correlation ID. Errors use the stable `error.code`, safe `error.message`, and `error.requestId` envelope.
- Mutations that can be retried require idempotency keys. Changed payload under a reused key is rejected as a conflict.
- Pagination is bounded and stable. Operational metrics identify source and freshness; unavailable/stale values are never silently converted to zero.
- No client-side role check is a security boundary.

## Environment and migration policy

Development, staging, and production use isolated PostgreSQL databases, object-storage buckets, credentials, and API origins. Firebase remains in staged compatibility mode until identity mapping, repeatable backfill, reconciliation, security review, client compatibility, monitoring, backup/restore, rollback rehearsal, and explicit go/no-go approval are complete.

Do not perform production schema migrations, bulk data movement, Firebase shutdown, or destructive legacy cleanup as part of ordinary feature work.

## Delivery gates

1. Keep schema changes in reviewed Alembic migrations with upgrade and downgrade/recovery considerations.
2. Add unit, integration, authorization, idempotency, and contract tests with each capability.
3. Test migrations against isolated staging data before production.
4. Ensure logs contain request IDs but no passwords, tokens, raw audio, or unnecessary personal data.
5. Verify audio retention behavior end-to-end: the backend issues a durable receipt only after integrity verification and durable metadata/consent commit; Android persists the receipt and SYNCED state locally before any retention action.
6. Publish implementation status honestly. No mock metrics, fake success, or claims of production readiness.

## Current implementation boundary

The backend currently contains the initial PostgreSQL platform tables, health endpoints, and an initial admin-authentication foundation. Contributor identity exchange, complete contribution/media workflows, all Admin Panel capabilities, MFA, and end-to-end Android receipt persistence remain staged work. See the roadmap and integration audits before enabling a client feature.
