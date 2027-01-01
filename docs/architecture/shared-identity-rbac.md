# Shared KDA Identity and Progressive RBAC

**Status:** Accepted target architecture. Implementation is staged; the current Contributor and AdminUser tables are transitional.

## 1. Core decision

KDA uses one logical account per person across Android, KD Website, and KDA Admin Panel. The applications are separate clients, not separate identity domains.

When a contributor is promoted, only authorization metadata changes. The person keeps the same canonical account ID, username/email, password, contributions, consent history, and identity links. Do not create a new AdminUser or separate staff password for an existing contributor.

Public self-registration always creates CONTRIBUTOR. Higher privileges require an explicit, audited backend role assignment.

## 2. Contributor level versus security role

Store contributor progress separately from authorization:

- contributor_level: integer starting at 0; represents quality/participation progression.
- role: one explicit security role, assigned by trusted backend policy.

A high contributor level may be evidence considered by an administrator, but it never automatically grants a privileged role.

## 3. Canonical account model

Target account fields:

- id: stable canonical UUID.
- email: normalized, unique where present.
- username: normalized, unique where present.
- password_hash: nullable during provider-linked migration; never returned by APIs.
- display_name.
- role: VISITOR, CONTRIBUTOR, VALIDATOR, EXPERT, RESEARCHER, MODERATOR, DATA_STEWARD, AUDITOR, ADMIN, or SUPER_ADMIN.
- contributor_level: non-negative integer, default 0.
- status: ACTIVE, SUSPENDED, or DEACTIVATED.
- email_verified_at and credential/security timestamps.
- created_at and updated_at.

Target identity-provider link fields:

- canonical user_id.
- provider and issuer.
- provider_subject (for example, an existing Firebase UID).
- verified_at.
- linked_at and linked_by.
- linking method and migration provenance.

A provider/issuer/subject tuple is unique and may link to exactly one canonical account. Do not merge accounts by email alone. Link only after proof of control of both accounts or an audited operator process.

Target session fields:

- canonical user_id.
- cryptographically random opaque token, stored only as a cryptographic hash.
- created_at, expires_at, revoked_at, last_seen_at.
- authentication strength/MFA timestamp where applicable.

## 4. Roles and boundaries

- VISITOR: unauthenticated/public read-only state.
- CONTRIBUTOR: only public self-registration role; own contributions and drafts.
- VALIDATOR: peer validation and quality review.
- EXPERT: linguistic/cultural verification.
- RESEARCHER: approved research-ready dataset/API access.
- MODERATOR: community safety and reports.
- DATA_STEWARD: metadata and data governance.
- AUDITOR: read-only audit oversight.
- ADMIN: operational Admin Panel access and permitted operations.
- SUPER_ADMIN: administrator lifecycle and platform-wide security controls.

Only ADMIN and SUPER_ADMIN receive ACCESS_ADMIN_PANEL. The backend must enforce every permission; UI visibility is advisory.

ADMIN may assign operational roles only within the approved permission matrix. SUPER_ADMIN controls ADMIN appointment. SUPER_ADMIN itself is bootstrap-only and cannot be granted through public signup or ordinary role-management API.

## 5. Authentication and Admin Panel session

The Admin Panel is a separate web application. It authenticates the same existing KDA account through a shared identity/session service; a separate sign-in route is acceptable, separate credentials are not.

Recommended browser flow:

1. Redirect to the shared identity service.
2. Authenticate the same account credentials used by the KDA contributor clients.
3. Enforce MFA for Admin Panel access.
4. Exchange a one-time authorization code server-to-server using state, nonce, issuer, audience, and redirect URI validation.
5. Create a server-side BFF session and return only an HttpOnly, Secure (production), SameSite cookie to the browser.
6. Call the canonical API server-to-server. Never expose bearer tokens or service credentials to browser JavaScript.

Sessions must be revocable, expire server-side, rotate after authentication/privilege elevation, and be invalidated promptly when an account is suspended or its role is reduced. Protect cookie-authenticated mutations with CSRF and exact origin checks.

## 6. Existing model reconciliation

Current transitional models include:

- Contributor: external provider identity and contribution ownership.
- AdminUser/AdminSession: separate administrator credentials and sessions.

These are not the final identity model. Migration must:

1. Inventory all existing contributor provider subjects, Firebase UIDs, Website users, AdminUser records, sessions, and related contributions.
2. Create canonical accounts and explicit identity links with provenance.
3. Preserve source IDs and all contribution/consent/audit relationships.
4. Link existing AdminUser identities only through verified ownership or controlled audited migration.
5. Never automatically merge a contributor and AdminUser because their email strings match.
6. Ensure a promoted contributor retains one canonical account ID and one credential authority.
7. Run reconciliation reports for account counts, linked identities, contributions, consent, roles, and audit history.
8. Keep old paths available for rollback until parity and security gates pass.
9. Retire legacy AdminUser/AdminSession only after migration, MFA, session revocation, and authorization tests pass.

No destructive migration or Firebase shutdown is authorized by this design document.

## 7. Required API capabilities

The canonical API must provide verified operations for:

- current account and current permissions;
- sign-in/authorization-code initiation and callback/token exchange;
- logout, session revocation, and session status;
- contributor profile and progression level;
- role change with actor/target authorization and mandatory reason;
- account status/suspension;
- MFA enrollment/challenge/step-up;
- identity-provider linking/unlinking with proof of control;
- append-only audit events.

Publish these operations in OpenAPI only when implemented and tested. Do not invent frontend calls to routes that do not exist.

## 8. Required security tests

- Public signup always creates CONTRIBUTOR.
- A contributor cannot set role or contributor_level through client payloads.
- Contributor level changes never grant role permissions.
- Promoting a user changes role but preserves canonical account ID, credentials, contributions, and consent.
- Contributor and operational roles cannot access Admin Panel routes.
- ADMIN cannot appoint ADMIN or SUPER_ADMIN.
- SUPER_ADMIN can appoint ADMIN but cannot grant SUPER_ADMIN through ordinary role APIs.
- Unknown, conflicting, missing, or stale authorization state fails closed.
- No email-only identity merge.
- Revoked, expired, suspended, disabled, and MFA-incomplete sessions are denied.
- Role changes and sensitive actions create immutable audit events.

## 9. Rollout gates

Do not enable production shared Admin Panel login until identity linking, credential authority, MFA, session security, CSRF, role boundaries, audit, reconciliation, backup/restore, and rollback have been reviewed and tested.


## 10. Implementation status

The canonical backend currently implements the first shared-authentication slice:

- Contributor-only public registration at role `CONTRIBUTOR`, level `0`.
- Common email-or-username/password login.
- Opaque server-side sessions with hashed token storage, expiry, logout revocation, and account-status checks.
- Bcrypt-to-Argon2id password hash upgrade after successful authentication.
- Current-account and permission response.
- Encrypted TOTP enrollment and session step-up with one-time recovery codes, lockout after repeated failures, and replay prevention.
- Permission dependency with recent-MFA enforcement for privileged Admin/Super Admin operations.
- Audited role changes that revoke the target account's existing sessions.

Still required before production rollout:

- Email verification and password recovery.
- MFA device management, secure MFA reset/recovery workflow, and backup/re-encryption procedure for key rotation.
- Verified Firebase UID and KD Website identity linking/reconciliation.
- Admin Panel server-side BFF session, one-time authorization code exchange, secure cookies, CSRF, and exact-origin validation.
- Account migration reports, backup/restore rehearsal, production migration review, and rollback plan.

The current bearer-session API is an initial integration contract for trusted clients. A browser Admin Panel must not store its bearer token in browser JavaScript or local storage; it must use a server-side BFF session. This implementation status does not authorize production cutover.
