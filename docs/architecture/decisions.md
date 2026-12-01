# Architecture guardrails

## Canonical data ownership

PostgreSQL is the authoritative database for structured platform records. Audio binaries belong in private object storage, with integrity metadata and durable references recorded in PostgreSQL.

## Application boundaries

KDA Android, KD Website, and KDA Admin Panel are separately deployed clients. They communicate with the canonical backend through versioned HTTPS APIs. No client may access production PostgreSQL or private object storage directly.

## Offline-first capture and safe synchronization

Android must continue recording and queueing contributions offline. A server-side object-exists check alone is not proof of successful synchronization.

A sync receipt must bind at least the stable contribution ID, object key/version, verified byte size, verified SHA-256, consent evidence reference, and server acceptance time. The client persists the receipt and synced state transactionally in Room before any local audio cleanup is considered. Local audio is never deleted on upload success alone.

## Staged Firebase migration

Firebase remains operational during the transition. Migration requires documented parity, repeatable backfill, reconciliation, security review, client compatibility, observability, rollback procedures, and explicit approval. No big-bang cutover.

## Authorization

The API owns authorization decisions. Admin and Super Admin are distinct roles. Privileged admin access requires MFA before production. Browser UI checks are never a security boundary.

## Reliability

Mutating operations should use stable IDs, idempotency keys, explicit state transitions, and audit records. Readiness and telemetry must distinguish unavailable or stale data from a real zero.
