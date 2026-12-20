# Legacy Website account linking contract

**Status:** design contract only. No endpoint is implemented by this document.

## Why this is a separate stage

The Website currently authenticates legacy accounts with its own bcrypt password hash and an HTTP-only, opaque Website session cookie. The canonical backend currently exposes admin authentication only; it does not expose contributor authentication, Firebase ID-token verification, or a Website-account linking endpoint. The Website must not call a guessed endpoint or write directly to the canonical database.

The first migration stage must prove control of both:
1. the existing Website account, by verifying its existing password on the Website server; and
2. the target canonical identity, by verifying a Firebase ID token on the canonical backend against the configured Firebase project.

Email equality is not proof and must never be used to select or merge accounts.

## Proposed trust boundary

- The browser never receives a Website signing key, backend service credential, or canonical database credential.
- The Website server remains responsible for checking the legacy bcrypt hash and issuing a short-lived signed migration assertion.
- The canonical backend verifies that assertion using a pinned Website public key, then independently verifies the Firebase ID token using Firebase Admin SDK credentials.
- The Website server-to-backend call is server-side only, over HTTPS.
- The assertion is single-purpose, short-lived, audience-bound, issuer-bound, and single-use. Required claims: `iss`, `aud`, `sub` (immutable Website user ID), `iat`, `exp`, `jti`, and a fixed purpose claim such as `purpose=website_account_link`.
- The assertion must not contain email, username, password, password hash, session token, or provider subject.

## Proposed API contract

### POST /api/v1/identity/website-link

Server-to-server only. Request body:
- `website_assertion`: signed short-lived assertion issued after successful legacy password verification.
- `firebase_id_token`: Firebase ID token obtained for the identity being linked.

Successful response:
- `contributor_id`: canonical contributor UUID.
- `link_status`: `created` or `already_linked`.
- `linked_at`: server timestamp.

The endpoint must not return raw bearer credentials or provider tokens.

### Transactional rules

1. Verify signature, issuer, audience, purpose, issued-at and expiry claims.
2. Atomically consume the assertion `jti`; reject replay.
3. Verify the Firebase token server-side, including signature, issuer, audience/project, expiry, and subject.
4. Resolve the provider identity only by verified provider + provider subject, never by email.
5. Enforce one Website account ↔ one canonical contributor mapping with database unique constraints.
6. If either side is already linked to a different identity, return a generic conflict and require manual review. Never auto-merge.
7. Create the link and append an audit event in the same database transaction.
8. Make retries idempotent only for the exact same Website account and verified provider identity.
9. Do not change Website `User.id`, contribution ownership, profile, validation history, consent evidence, or existing records.
10. Do not migrate or revoke existing Website sessions in this stage.

## Website integration sequence

1. User signs in with the existing Website login. The Website verifies bcrypt on the server and establishes its existing HTTP-only session.
2. The Website BFF starts a CSRF-protected link operation for that authenticated session.
3. The user completes Firebase authentication in the supported client flow; the Firebase ID token is posted to the Website BFF, not directly to a public backend endpoint.
4. The Website BFF issues the short-lived signed assertion for the authenticated Website user's immutable ID and calls the canonical API server-to-server.
5. On success, the Website BFF stores the returned canonical contributor ID in `canonicalAccountId` and records a local audit entry. It must verify that any existing mapping is either absent or exactly the same.
6. The Website continues issuing its existing secure session cookie. The canonical mapping is not by itself a replacement for session authentication.
7. A later, separately reviewed cutover can make canonical authentication the common login across Website and Android.

## Required backend implementation prerequisites

- Add Firebase Admin SDK verification with explicit project ID and service identity configuration.
- Add a Website assertion verifier with pinned public key(s), key rotation support, strict algorithm allow-list, and claim validation.
- Add a durable consumed-assertion / idempotency record.
- Add a canonical Website-account-link table with unique constraints for Website account ID and contributor ID.
- Add a dedicated audit action that records IDs and outcome only, never tokens or personal data.
- Add rate limiting, generic conflict responses, structured security logging, and metrics that do not expose identity tokens.
- Add tests for invalid signature, wrong issuer/audience/purpose, expiry, replay, invalid Firebase token, disabled identity, same-pair retry, conflicting Website mapping, conflicting contributor mapping, transaction rollback, and absence of sensitive data in logs.

## Rollout and rollback

- Implement first against isolated test projects and disposable databases.
- Test with synthetic accounts only; do not use production credentials or real user accounts in CI.
- Take a verified backup and rehearse restore before any production migration.
- Keep the feature disabled by default until the Website mapping migration and canonical API are deployed and verified.
- Do not bulk-link accounts and do not infer identity from matching email addresses.
- Preserve all local Android audio and queued contributions. This Website identity stage must not alter Android sync or audio retention.

## Explicit non-goals

This stage does not implement contributor password authentication, admin promotion, role/level changes, account merging, email-based matching, session exchange, or production cutover. Privilege assignment remains backend-controlled and is a separate authorization stage.
