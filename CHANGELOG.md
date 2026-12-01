# Changelog

All notable changes to `ais-its-auth-service` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the service adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.2] - 2026-12-01

Super admins can view the platform as an organization role ("view-as"). Migration `0006` only
adds nullable columns and `CHECK`s to `sessions`; 0.2.1 replicas keep working on the upgraded
schema but ignore views (see _Upgrading from 0.2.1_ in the README). Contracts and kit are
unchanged (`@darmawanweb/ais-its-contracts` 0.4.2, `@darmawanweb/ais-its-nest` 0.3.2): the access
token claims keep their schema.

### Added

- `POST /api/v2/auth/view-as` `{ orgId, role }` (super admins only, kit `@RequirePlatformAdmin()`,
  and `users.is_platform_admin` re-checked): turns the caller's session into a view of one
  organization as `org_admin`, `fleet_manager`, `authority` (organizations of kind `authority`
  only, `422 ROLE_NOT_GRANTABLE` otherwise) or `viewer` — never `super_admin` (`400`). The
  returned access token, and every refresh until the exit, carries exactly that role in that
  organization, so every service enforces that role's permissions and tenancy; `sub` stays the
  super admin's own user id (audit records name the real person), and the token names them as
  the RFC 8693 actor `act: { sub }` — an extra claim the contracts claim schema strips, so no
  consumer changes. The organization must exist (`404 ORGANIZATION_NOT_FOUND`); views do not
  nest (a view's token gets `403 PLATFORM_ADMIN_REQUIRED`, a session that already is a view
  `409 VIEW_AS_ACTIVE`). The refresh cookie is not touched.
- `POST /api/v2/auth/view-as/exit`: ends the view of the caller's session and returns a token
  with the account's own access in the same session — the organization active before the view
  (none when it was none or has been deleted since, also when its deletion commits while the
  exit runs: the exit's update is undone to a savepoint and redone without an organization), with
  the roles recomputed from the database. `409 VIEW_AS_NOT_ACTIVE` without a view. It takes any
  access token of the session, so a view's token can be traded for the account's own access, as
  switch-org trades any token for another organization's: an accepted risk (README, _API_,
  **View-as**).
  A view is the real role, not a read-only preview: what the viewed role may change is changed
  for real, audited under the super admin (the API descriptions say so for the web app's banner).
- `GET /api/v2/me` (and `PATCH /me`) returns `viewAs`: `null`, or `{ role, orgId, orgName,
orgSlug, orgKind, realRoles, returnOrgId, startedAt }` of the session's view, for the web app's
  banner and exit button.
- Audit records `auth.view_as.start` (`meta.role`) and `auth.view_as.end` (`meta.role`,
  `meta.startedAt`, `meta.reason`: `exit` or `logout`), both in the viewed organization (target
  `session`), through the transactional outbox. They name no other organization: the viewed
  organization's admins read them.
- `AuditedTransaction.savepoint` (`Transactions.run`): a step under a savepoint, undone with its
  records when it throws while the transaction goes on.
- Migration `0006_session_view_as.sql`: `sessions.view_as_role`, `view_as_started_at` and
  `view_as_return_org_id`, with `CHECK`s (the role is an organization role; role and start time
  are set together; a return organization only during a view).
- Error codes `VIEW_AS_ACTIVE` and `VIEW_AS_NOT_ACTIVE` (409).

### Changed

- `POST /auth/switch-org` answers `409 VIEW_AS_ACTIVE` while the session is a view (leave it
  first), and locks the session row while it switches.
- A refresh during a view keeps issuing the viewed role (no membership backs a view; it holds
  while the account is a platform admin, otherwise the refresh revokes the session like a
  removed membership). Signing out of a view also records `auth.view_as.end`.
- `openapi.json` regenerated (0.2.2): the two routes, `StartViewAsDto`, `ViewAsDto`,
  `ViewAsResponseDto`, `MeDto.viewAs`, the `409` of switch-org.

### Fixed

- A refresh racing a revocation of its session (sign-out elsewhere, password reset, disabled
  account, removed member, deleted organization) could still rotate it and return an access token
  of the revoked session (refused here at once, but accepted by the other services until it
  expired). The refresh now locks the session row (`FOR NO KEY UPDATE`, the lock its
  `last_used_at` update took anyway) before deciding, so it waits for such a revocation and then
  refuses; view starts, ends and organization switches take the same lock.
- `POST /auth/switch-org` racing the deletion of the organization it switches to answered
  `500 INTERNAL_ERROR` (the foreign key `sessions_org_id_fkey` violated once the deletion
  committed, its name shown outside production); it answers `404 ORGANIZATION_NOT_FOUND`.

## [0.2.1] - 2026-11-29

Patch release: `@darmawanweb/ais-its-contracts` 0.4.1 and `@darmawanweb/ais-its-nest` 0.3.1 (kit
UPGRADING 0.3.0 -> 0.3.1), the `security` methods of the methodology catalog, and access tokens
that end with their session on this service's routes and at the gateway. No migration; 0.2.0 and
0.2.1 replicas can run side by side (see _Upgrading from 0.2.0_ in the README).

### Added

- `LICENSE` (Private License, as the other AIS Maritime Intelligence repositories) and a
  _License_ section in the README.
- `GET /api/v2/auth/methodology` lists the 13 `security` methods of the catalog
  (`IMPLEMENTED_METHOD_IDS`): the 12 implemented here, each tagged `@method <id>` in the TSDoc of
  its symbol (`ARGON2_PARAMETERS`, `checkPasswordPolicy`, `THROTTLE_LIMITS`, `decideRefresh`,
  `sealSecret`, `retirementGraceSeconds`, `verifyTotp`, `grantableScopes`, `MembersService.invite`,
  `clientInfo`, `rotationGraceEnd`, `csvCell`; `pnpm references:verify` in the contracts
  repository reports no problem), and `security.api_key_hashing` (contracts `hashApiKey`, applied
  here). The README _Methodology & references_ table links each to `docs/METHODOLOGY.md`.
- `aisits_auth_session_checks_total{outcome}` (`active`, `ended`, `error`).

### Changed

- Dependencies: contracts `^0.4.1`, kit `^0.3.1` (the lockfile moves both; one copy of contracts).
- NATS credentials (kit `^0.3.2` with contracts `^0.4.2`, kit UPGRADING 0.3.1 -> 0.3.2; one copy
  of each in the lockfile): `NATS_USER` + `NATS_PASSWORD`, `NATS_TOKEN`, `NATS_CREDS_FILE` or
  `NATS_NKEY_SEED`, and `NATS_TLS_CA_FILE` for a private CA (README _Configuration_,
  `.env.example`). The startup line names the method; a production instance without credentials
  logs a warning at connect (`NATS_ALLOW_ANONYMOUS=true` for a bus protected otherwise). No code
  change.
- `Dockerfile`: the `node:24-alpine` base image is pinned by digest (Dependabot's `docker`
  updates move it).
- Audit labels travel in `audit.recorded.v1` `labels` (contracts 0.4.1). Producer: `Transactions`
  passes the names read in the change's transaction as `entry.labels` (names the caller gives
  win) instead of `meta.auditLabels`; `withCapturedLabels` is gone; a failed sign-in states that
  it has no names to look up. Consumer: `labels.targetLabel` of other services is stored for
  target types this service does not own (users, organizations, API keys and invitations are
  always named from its tables), every name only from this service itself (`trustedLabelsOf`); a
  stated `null` is kept, missing names are resolved as before (`labelsFor`, with the producer's
  `meta.targetLabel` / `meta.name` as fallback for foreign targets). Records of auth 0.2.0 with
  `meta.auditLabels` are still read and the key is still dropped from the stored `meta`.
- `openapi.json` regenerated: `POST /auth/keys/rotate` (`@RequirePlatformAdmin()`, no API keys)
  says that API keys get `401 INVALID_API_KEY`.

### Fixed

- An access token outlived its session for the rest of its 15 minutes: after logout,
  `DELETE /auth/sessions/:id`, refresh token reuse detection (the stolen family revoked), a disabled
  account, a removed member or a deleted organization, it still opened this service's routes
  (`GET /me`, password, MFA, members, API keys) and passed the gateway's `forwardAuth`
  (`GET /auth/verify`, i.e. `/tiles` and `/api/v1`). Both now check the token's session in the
  `sessions` table (`SessionLiveness`; a global interceptor after the kit's guard, and
  `ForwardAuthService`) and answer `401` (`invalid_token`) for an ended one. Sessions found active
  are remembered for 5 s per replica; the replica that ends a session by logout, `DELETE
/auth/sessions/:id` or reuse detection forgets it at once; a database failure keeps the
  stateless answer (logged without bound values, counted). The other services still verify
  statelessly (README, _Spec notes and deviations_).

## [0.2.0] - 2026-11-26

Upgrade to `@darmawanweb/ais-its-contracts` 0.4.0 and `@darmawanweb/ais-its-nest` 0.3.0 (the
local workarounds for the platform issues this service reported are gone), the backend gaps the
web app reported for the admin pages, and the security hardening made after 0.1.0. Migrations
`0003` and `0004` only add nullable columns and a `CHECK`, `0005` creates the audit outbox table;
0.1.0 and 0.2.0 replicas can run side by side during a rolling update, but only 0.2.0 serves the
new routes, captures audit names, queues its audit records in the outbox and enforces API key
expiry and rotation grace periods (see the README, Operations).

### Added

- Audit records carry `actorName`, `actorEmail`, `orgName` and `targetLabel` (migration `0003`):
  the actor's name and e-mail or the API key's name, the organization's name, and this service's
  targets from its tables (users `Name <e-mail>`, organizations, API keys `Name (sk_<id>)`,
  invitations by address) or other services' targets from the producer's `meta.targetLabel` /
  `meta.name`. This service's own records carry the names read in the transaction of the change
  they describe (`meta.auditLabels`, which the `auth-audit` consumer stores as the names and drops
  from `meta`; `organization.delete` and `membership.invite.cancel` are recorded before the row
  goes), so renames, deletions and a relay or consumer backlog (NATS outage, lag) do not change
  their history. Other services' records get the names as they are when the record arrives. Rows
  of 0.1.0 show the current names. `pnpm seed:demo` stores the names too.
- `GET /api/v2/audit-logs` filters `actorEmail` (case-insensitive) and `actionPrefix` (e.g.
  `membership.`, matched literally).
- `GET /api/v2/audit-logs/actions?actionPrefix&orgId&from&to` (`audit:read`, same scope): the
  distinct actions of the range with `count` and `lastAt` (default 30 days, at most 366, at most
  500 actions), for the filter suggestions.
- `GET /api/v2/audit-logs.csv` (`audit:read`): the records of the listing's filters as one streamed
  RFC 4180 file (`Content-Disposition: attachment; filename="audit-logs-<orgId|all>-<from>_<to>.csv"`,
  exposed cross-origin; `Cache-Control: no-store`), read in keyset batches of 1 000; cells that a
  spreadsheet would run as formulas get a leading apostrophe (OWASP CSV injection); errors before
  the first byte are problem details, a failure mid-transfer aborts the connection.
- `POST /api/v2/organizations/:id/invitations/:invitationId/resend` (`user:manage`, optional body
  `{ locale }`) → `200 SentInvitationDto`: a new link replaces the old one (which stops working),
  role and name stay, the role is checked again against the organization's kind. Invitation
  e-mails have a budget per address and organization: 4 per hour — the invitation and 3 more,
  whether resent, renewed by `POST …/members` for the pending address, or sent anew after a
  withdrawal — then `429 RATE_LIMITED` (with `Retry-After`; the previous link keeps working). It
  is consumed only once the invitation was found in the organization, so ids of another tenant's
  invitations cannot use it up. Audited as `membership.invite.resend`.
- `InvitationDto.invitedByName` (current name of the inviting admin).
- `GET /api/v2/organizations` rows carry `memberCount` and `apiKeyCount` (keys that work now), and
  `GET /api/v2/organizations/stats?search` (`org:manage`) answers
  `{ total, byKind: { shipping_company, authority, platform, research } }` over every page.
- `GET /api/v2/users` accepts `ids=a,b,c` (batch lookup of up to 100 ids) and `orgId` (members of
  an organization).
- API keys may expire: `POST /api/v2/api-keys { expiresAt }`, an ISO-8601 UTC timestamp with
  seconds and `Z` (`2027-01-01T00:00:00Z`, contracts `isIsoDateTime`) in the future; anything else
  — week or ordinal dates, the basic format, signed years, offsets, times without a zone, `null`,
  a past time — answers `400 VALIDATION_FAILED` (`field: expiresAt`). Introspection treats the key
  as inactive from then on. `ApiKeyDto`
  gains `expiresAt`, `status` (`active` | `expired` | `revoked`), `rotatedAt` and
  `previousKeyExpiresAt` (migration `0004`).
- `POST /api/v2/api-keys/:id/rotate { gracePeriodMin? }` (`api_key:manage`): a new secret,
  returned once, for the same key id and prefix (telemetry binds devices to the key id); the
  replaced secret keeps working for the grace period (an integer number of minutes, default 24 h,
  at most 7 days, 0 = at once; `null` answers `400 VALIDATION_FAILED`, it never removes the grace
  period). The body may be omitted (`requestBody.required: false` in `openapi.json`).
  An `org_admin` cannot rotate a key whose scopes it could not grant (`403 SCOPE_NOT_GRANTABLE`,
  e.g. `ais:ingest`); revoked or expired keys answer `409 API_KEY_INACTIVE`. Audited as
  `api_key.rotate`; `aisits_auth_api_key_introspections_total{outcome="active_previous"}` counts
  uses of a replaced secret. Housekeeping forgets replaced secrets after their grace period.
- Rotation of `KEY_ENCRYPTION_SECRET`: `KEY_ENCRYPTION_SECRET_PREVIOUS` (values it sealed still
  open) and `pnpm rotate:key-secret` (re-seals signing keys and MFA secrets in one transaction).

### Changed

- This service's own audit records go through the transactional outbox (kit
  `AuditService.enqueue` and `OutboxModule` in per-key mode, migration `0005_audit_outbox.sql`,
  `src/db/transactions.ts`): each is written in the transaction of the change it describes, so a
  NATS outage delays it instead of dropping it (it was best effort, counted only in
  `aisits_audit_failures_total`) and a rolled-back change is never recorded. `membership.invite`,
  `membership.invite.resend`, `auth.password.reset_request` and `auth.signing_key.rotate` are
  queued right after the e-mail request or the key store transaction whose outcome they report
  (durable, not atomic); `auth.login.failed` stays best effort (no outbox row per attempt). E-mail
  requests stay out of the outbox: they carry the raw link token, which the database never stores.
- `@darmawanweb/ais-its-contracts` ^0.4.0 and `@darmawanweb/ais-its-nest` ^0.3.0. Metric fields
  use the kit's `Counter` type (`src/common/metrics.ts` removed); API key hashes come from contracts
  `hashApiKey` (same SHA-256 hex, now asynchronous).
- `openapi.json` declares the refresh cookie as the security scheme `refreshCookie`
  (`apiKey` in the cookie `aisits_rt`, kit `REFRESH_COOKIE_SECURITY_SCHEME`) on refresh and
  logout, the page maximum of 1 000 000, `uuid` path parameters and the new routes; the bodies of
  `POST /api-keys/:id/rotate` and `POST …/invitations/:invitationId/resend` are optional
  (`requestBody.required: false`) and `gracePeriodMin` is an `integer`.
- Malformed path ids answer `400 VALIDATION_FAILED` with the parameter as `field` (kit
  `@UuidParam()` instead of `ParseUUIDPipe`).
- `POST /api/v2/auth/keys/rotate` is guarded by the kit's `@RequirePlatformAdmin()` instead of an
  in-handler check: other callers get `403 PLATFORM_ADMIN_REQUIRED` (was `403 FORBIDDEN`), and
  `openapi.json` documents `x-required-roles: ["super_admin"]`.
- `PATCH /api/v2/organizations/:id` refuses `null` for `name`, `slug` and `kind`
  (`400 VALIDATION_FAILED`) instead of failing on the `NOT NULL` column.
- The `auth-audit` consumer dead-letters a record the database can never store (SQLSTATE classes
  `22`, `23`, `54`, e.g. a target id above the btree index limit) at its first delivery with
  `DeadLetterError` (`dlq.AUDIT.auth-audit`) instead of retrying it until `maxDeliver`;
  `aisits_auth_audit_logs_persisted_total` gains `outcome="dead_letter"`.
- Migrations are resolved from the package (`MIGRATIONS_DIR`) for the service, `pnpm migrate` and
  `pnpm seed:demo`, whatever the working directory.
- `TRUSTED_PROXIES`: production guidance (the gateway only) in `.env.example` and the README; the
  kit warns at boot while production runs with the default.

### Removed

- Local workarounds now provided by the kit: `src/db/errors.ts` (`SanitizedDatabaseError`,
  `withoutQueryValues` around every `users` write, the local `isUniqueViolation`; the kit sanitizes
  logs, problem details and DLQ headers and provides `isUniqueViolation`), `src/domain/client-ip.ts`
  (`normalizeClientIp`; the kit's `clientIp` has the same case table), the `REFRESH_COOKIE_DESCRIPTION`
  prose in place of a security scheme, and the `@darmawanweb/ais-its-nest` entry of `.pnpmfile.cjs`
  (the kit no longer declares test peers; the hook now strips `@nestjs/terminus`' optional gRPC
  peers, as the template does).

### Security

- `ais:ingest` API keys (the AIS feed shared by every tenant) can only be granted by super admins;
  `org_admin`s get `403 SCOPE_NOT_GRANTABLE` and grant `telemetry:ingest` and `ais:read` only.
- `POST /organizations/:id/members` no longer attaches existing accounts of any tenant: it records
  an invitation (new table `membership_invitations`, migration `0002`) and e-mails the link; the
  membership is written when the invitee accepts it with `POST /auth/password/reset`. The answer,
  the new `GET /organizations/:id/invitations` and the audit record (target
  `membership_invitation`) are identical for new and existing addresses and show only what the
  admin typed. New `DELETE /organizations/:id/invitations/:invitationId`; kind changes also check
  the roles of pending invitations.
- Password resets and invitation acceptances lock the user row and write the password only
  `WHERE status <> 'disabled'`; disabling an account locks the row too, so a reset racing a
  disable can no longer re-enable the account. Password changes refuse disabled accounts the same
  way, and the login rehash is a compare-and-set on the old hash.
- Reset and invitation links are checked before the argon2id hash is computed, and failed
  attempts are throttled (10 / 15 min per IP), so anonymous garbage no longer slows down sign-in.
- Failed database writes no longer put password hashes, sealed MFA secrets or e-mail addresses
  into logs or responses (the kit's sanitization; regression tests for a failed password write
  and a duplicate e-mail). Failures the service logs itself — background work (the
  forgot-password lookup), the periodic jobs (housekeeping, key retirement) and the signing key
  reload — used drizzle's message, which lists every bound value (e.g. the looked-up e-mail
  address); they are logged with `sanitizeError` now. So are the failures of the CLIs
  (`src/common/cli.ts`, exit code 1): `pnpm rotate:key-secret` no longer logs the new sealed MFA
  secret of a failed re-seal, `pnpm seed:demo` no longer prints the argon2id hash of
  `SEED_DEMO_PASSWORD` when an insert fails.
- `pnpm seed:demo` refuses `NODE_ENV=production` unless `SEED_DEMO_ALLOW_PRODUCTION=true` and a
  non-default `SEED_DEMO_PASSWORD` are set, and audits everything it creates.

### Fixed

- A malformed client address from a trusted proxy (`X-Forwarded-For: foo`, `1.2.3.4:5678`,
  `[2001:db8::1]`) no longer makes login and MFA verification fail with `500`: client IPs are
  normalized (ports, brackets, zone ids stripped; anything else `null`) for sessions and
  throttle keys.
- `POST /auth/refresh` clears the cookie only for refusals that end the session
  (`INVALID_REFRESH_TOKEN`, `REFRESH_TOKEN_REUSED`, `ACCOUNT_DISABLED`), and the access token is
  signed before the rotation commits, so a transient failure (database outage, no signing key)
  neither logs the user out nor turns the retry into a reuse detection.
- The audit consumer stores events with characters PostgreSQL refuses (U+0000, lone surrogates)
  or absurdly nested `meta` instead of retrying them until they reach the DLQ.
- Sign-in writes the session, its refresh token and `last_login_at` in one transaction (they were
  separate statements, so a failure in between left a session without token), and a failed
  token signature now rolls the new session back. `POST /auth/switch-org` keeps the session's
  organization when the access token cannot be signed (`503`), instead of switching it without
  answering a token.
- `openapi.json` no longer references an undeclared security scheme (`aisits_rt`).
- The Docker image no longer installs test-only packages (`testcontainers`, `@nestjs/testing`
  and their tree: dockerode, ssh2, archiver, …), terminus' optional gRPC peers nor
  `@opentelemetry/sdk-node` (about 460 MB uncompressed, 182 MB of it `node_modules`).

## [0.1.0] - 2026-11-21

### Added

- Identity model of spec §13.1 (schema `auth`): `organizations`, `users` (unique on
  `lower(email)`), `memberships`, `sessions`, `refresh_tokens`, `password_reset_tokens`,
  `api_keys`, `signing_keys` and the `audit_logs` hypertable (compressed after 7 days, kept 2 years).
- Sign-in with argon2id passwords (m = 19 456 KiB, t = 2, p = 1, transparent rehash), constant-time
  answers for unknown accounts, `INVALID_CREDENTIALS` for every credential failure, and Valkey
  throttles (5 failures / 15 min per e-mail, 20 / 15 min per IP, `429 RATE_LIMITED` with
  `Retry-After`).
- Sessions with rotating opaque refresh tokens in the `aisits_rt` cookie (`HttpOnly`, `Secure`
  configurable, `SameSite=Strict`, `Path=/api/v2/auth`, 30 days), reuse detection revoking the
  whole family, Origin checks against CSRF on refresh and logout, session list/revocation and
  `POST /auth/switch-org`.
- EdDSA (Ed25519) access tokens (spec §8.2) signed with keys generated on first boot, sealed with
  AES-256-GCM under an HKDF-SHA256 key from `KEY_ENCRYPTION_SECRET`, kid = RFC 7638 thumbprint;
  `GET /.well-known/jwks.json` (active + retiring keys), `POST /auth/keys/rotate` (super admins) and
  a retirement job; the service verifies its own tokens with a local key resolver.
- TOTP MFA (setup, enable, disable, login second step with a 5-minute single-use MFA token),
  secrets sealed at rest, single-use codes.
- Password reset (`202` always, link in the URL fragment, 30 minutes, single use, revokes every
  session), password change (revokes the other sessions) and invitations, requested from the
  notification service through `notify.email.requested.v1` on the `NOTIFY` work queue.
- Organizations and members administration with tenancy (`org_admin` within the active
  organization, super admins everywhere), last-admin protection, `authority` grantable only in
  authority organizations (also enforced on kind changes), removal revoking the member's
  sessions; `/me`; user directory and account status for super admins.
- API keys (`sk_<id>_<secret>`, SHA-256 at rest, shown once) per organization and
  `POST /internal/api-keys/introspect` (`X-Internal-Token`, `last_used_at` at most once a minute).
- Traefik `forwardAuth` endpoint `GET /auth/verify` (`X-User-Id`, `X-Org-Id`, `X-Roles`).
- Central audit log: durable consumer `auth-audit` persisting `audit.recorded.v1` of every service
  idempotently; own security events recorded through the kit `AuditService`;
  `GET /audit-logs` with cursor pagination and tenancy.
- Bootstrap of the platform organization and super admin on an empty database, hourly
  housekeeping of ended sessions and tokens, and `pnpm seed:demo` (demo shipping company and
  authority, one user per role, two API keys).
- Metrics `aisits_auth_logins_total`, `aisits_auth_token_refreshes_total`,
  `aisits_auth_emails_requested_total`, `aisits_auth_api_key_introspections_total`,
  `aisits_auth_audit_logs_persisted_total`; unit and integration tests; OpenAPI document; Docker
  image.

[Unreleased]: https://github.com/DarmawanWeb/ais-its-auth-service/compare/v0.2.2...HEAD
[0.2.2]: https://github.com/DarmawanWeb/ais-its-auth-service/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/DarmawanWeb/ais-its-auth-service/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/DarmawanWeb/ais-its-auth-service/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/DarmawanWeb/ais-its-auth-service/releases/tag/v0.1.0
