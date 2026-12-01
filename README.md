# ais-its-auth-service

Identity, organizations, memberships and roles, sessions, JWT signing keys and JWKS, API keys, MFA
and the central audit log of **AIS Maritime Intelligence** v2.

Service `auth` (port **3001**, PostgreSQL schema `auth`): NestJS 12 + Fastify 5 on the platform kit
[`@darmawanweb/ais-its-nest`](https://github.com/DarmawanWeb/ais-its-contracts/tree/main/packages/nest)
and the contracts [`@darmawanweb/ais-its-contracts`](https://github.com/DarmawanWeb/ais-its-contracts/tree/main/packages/contracts),
TimescaleDB, NATS JetStream and Valkey. The normative engineering spec is
[`docs/PLATFORM_SPEC.md`](../../docs/PLATFORM_SPEC.md) (§5, §8, §13.1) of the central repository
[`ais-its-platform`](https://github.com/DarmawanWeb/ais-its-platform).

## Purpose and responsibilities

The auth service is the platform's identity provider and its security record keeper:

- **Accounts and tenants** — users (`active`, `invited`, `disabled`), organizations (tenants of kind
  `shipping_company`, `authority`, `platform`, `research`), memberships with one role per
  organization (`org_admin`, `fleet_manager`, `authority`, `viewer`) and the platform role
  `super_admin` (`users.is_platform_admin`). Accounts join an organization only by accepting an
  invitation, so no admin can attach — or learn anything about — accounts of other tenants.
- **Sign-in** — e-mail + password (argon2id), optional TOTP second factor, login throttling, and
  constant-time behaviour for unknown accounts.
- **Sessions** — rotating opaque refresh tokens in the `aisits_rt` cookie with reuse detection
  (a replayed token revokes its whole family), self-service session list/revocation, switching the
  active organization, and **view-as**: a super admin previews the platform as an `org_admin`,
  `fleet_manager`, `authority` or `viewer` of one organization — the session's tokens carry
  exactly that role until the exit, so every service enforces it.
- **Tokens** — EdDSA (Ed25519) access tokens of spec §8.2, signing keys generated on first boot,
  sealed at rest, rotated on demand and retired automatically; the JWKS for every other service;
  the Traefik `forwardAuth` endpoint for upstreams that do not verify tokens themselves.
- **Machine clients** — API keys (`sk_<id>_<secret>`) per organization and their introspection by
  the other services (`/internal/api-keys/introspect`); the shared-feed scope `ais:ingest` is
  granted by super admins only. Keys may expire (`expiresAt`) and get a new secret without
  downtime (rotation keeps the id, the replaced secret works for a grace period).
- **Password flows** — forgot/reset and invitations through `notify.email.requested.v1` on the
  `NOTIFY` work queue (the notification service sends the e-mails).
- **Central audit log** — the durable consumer `auth-audit` persists the `audit.recorded.v1`
  events of every service into the `audit_logs` hypertable, with the names of actor,
  organization and target (for its own records as they were when the record was written, for
  other services' records as they were when it arrived). Its own security events take the
  same path: each is written to the transactional outbox in the transaction of the change it
  describes (kit `AuditService.enqueue`) and published by the kit's `OutboxRelay`, so a NATS outage
  delays them instead of losing them. `GET /audit-logs` reads it per tenant (filters,
  action facet `GET /audit-logs/actions`, CSV export `GET /audit-logs.csv`).
- **Bootstrap** — the platform organization `AIS Maritime Intelligence` and a super admin on an
  empty database; `pnpm seed:demo` for demo data.

It does **not** send e-mails (notification service), rate-limit anonymous traffic in general (the
gateway does) or store other services' data (it only keeps their audit records).

## Architecture

```mermaid
flowchart LR
  web["Web app / API clients"] -->|"/api/v2/auth, /me, /organizations,<br/>/users, /api-keys, /audit-logs"| gw["Traefik gateway :8000"]
  gw --> auth
  gw -.->|"forwardAuth GET /api/v2/auth/verify<br/>(/api/v1, /tiles)"| auth
  services["Other services"] -->|"GET /.well-known/jwks.json<br/>(cached, verify locally)"| auth
  services -->|"POST /internal/api-keys/introspect<br/>X-Internal-Token"| auth
  subgraph auth["auth :3001"]
    direction TB
    ctl["controllers<br/>(global default-deny guard,<br/>local key resolver)"] --> svc["services<br/>(rules from src/domain)"] --> repo["drizzle repositories"]
    keys["SigningKeyStore<br/>(Ed25519, AES-256-GCM sealed)"]
    consumer["AuditLogConsumer<br/>(durable auth-audit)"]
    relay["OutboxRelay<br/>(kit, per-key, every replica)"]
  end
  repo --> pg[("PostgreSQL schema auth<br/>+ audit_logs hypertable, outbox")]
  keys --> pg
  svc --> valkey[("Valkey<br/>throttles, used MFA codes")]
  svc -->|"notify.email.requested.v1"| notify[["NOTIFY (work queue)"]]
  pg -->|"outbox rows (committed with the change)"| relay
  relay -->|"audit.recorded.v1 → audit.v1.auth"| audit[["AUDIT"]]
  services -->|"audit.v1.<service>"| audit
  audit --> consumer --> pg
  notify --> notification["notification service<br/>(consumer notification-email)"]
```

Layers: `controller → service → repository` per feature in `src/modules/<feature>/`; the rules
(password policy, rotation state machine, access rules, key life cycle, TOTP, secret box, origin
policy) are pure functions in `src/domain/` with unit tests. Tenancy is enforced in the services
on data loaded from the database (`src/domain/access-rules.ts`), never on organization ids sent by
the client. Multi-write operations (rotation, reset, member changes, organization deletion) run in
one transaction; the last-admin rule is checked under row locks. Every audited change runs in
`Transactions.run` ([`src/db/transactions.ts`](src/db/transactions.ts): the kit's
`withTransaction` with drizzle on the transaction's connection, so the repositories run unchanged)
and queues its `audit.recorded.v1` record in the same transaction; a rolled-back change leaves no
record. Four records report the outcome of an e-mail request or of the key store's own
transaction (`membership.invite`, `membership.invite.resend`, `auth.password.reset_request`,
`auth.signing_key.rotate`) and are queued right after it (`Transactions.record`: durable, not
atomic). Only `auth.login.failed` stays best effort (`AuditService.record`): a failed attempt
changes nothing, and an outbox row per attempt would turn credential stuffing into write load.

The service verifies its own access tokens with its local signing keys: `AuthModule.forRoot({
keyResolver })` gets `SigningKeyStore.keyResolver` (no HTTP call to itself), and `apiKeys: false`
(no auth route accepts API keys).

Startup follows the kit's lifecycle rule: connect, migrate, ensure the `NOTIFY` and `AUDIT` streams
(`onModuleInit`) → generate the first signing key when none is active, bootstrap an empty database,
start the `auth-audit` consumer, the outbox relay and the jobs (`onApplicationBootstrap`) → the port
opens. On `SIGTERM` readiness turns `503`, the relay finishes its pass, the consumer and background
e-mail requests drain, NATS drains, the pool closes; queued records wait in the outbox for the next
replica.

| Path                            | What                                                                                                                                                                                                                           |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `src/main.ts` / `src/server.ts` | tracing, then `bootstrapService()` with cookies                                                                                                                                                                                |
| `src/app.module.ts`             | database, NATS (`NOTIFY`, `AUDIT`), Valkey, kit auth with the local key resolver, the audit outbox, features                                                                                                                   |
| `src/db/`                       | drizzle schema, row types, `Transactions` (audited transactions) and `TransactionsModule` (kit `OutboxRelay`)                                                                                                                  |
| `src/config.ts`                 | zod environment schema (base variables + auth variables)                                                                                                                                                                       |
| `src/domain/`                   | pure rules: password policy/hashing, refresh rotation, access rules (incl. grantable scopes), view-as, TOTP, secret box, key life cycle, API key material and life cycle, origin policy, identity, audit labels, storable text |
| `src/modules/authentication/`   | login, MFA verify, refresh, logout, sessions, switch-org, view-as, MFA enrollment, `verify`                                                                                                                                    |
| `src/modules/sessions/`         | sessions and refresh rotation, own sessions and switch-org, views (`ViewAsService`), the session liveness check                                                                                                                |
| `src/modules/keys/`             | signing keys, JWKS, rotation, retirement job                                                                                                                                                                                   |
| `src/modules/passwords/`        | forgot/reset/change, invitations, one-time tokens                                                                                                                                                                              |
| `src/modules/organizations/`    | organizations, members and invitations                                                                                                                                                                                         |
| `src/modules/users/`            | `/me` and the user directory                                                                                                                                                                                                   |
| `src/modules/api-keys/`         | API keys and internal introspection                                                                                                                                                                                            |
| `src/modules/audit-logs/`       | `GET /audit-logs`, `/audit-logs/actions`, the CSV export; `src/consumers/audit-log.consumer.ts` writes the log                                                                                                                 |
| `src/modules/bootstrap/`        | first-boot bootstrap, demo seeder, hourly housekeeping                                                                                                                                                                         |
| `migrations/`                   | forward-only SQL (`0001_init.sql` … `0006_session_view_as.sql`)                                                                                                                                                                |
| `test/`                         | integration tests against TimescaleDB, NATS and Valkey containers                                                                                                                                                              |

## Data model

Schema `auth`, owned by `auth_svc`; [`migrations/0001_init.sql`](migrations/0001_init.sql),
[`0002_membership_invitations.sql`](migrations/0002_membership_invitations.sql),
[`0003_audit_log_labels.sql`](migrations/0003_audit_log_labels.sql) and
[`0004_api_key_expiry_rotation.sql`](migrations/0004_api_key_expiry_rotation.sql) are mirrored by
[`src/db/schema.ts`](src/db/schema.ts) (0003 and 0004 only add nullable columns and a `CHECK`;
neither rewrites a table or decompresses an `audit_logs` chunk).
[`0005_audit_outbox.sql`](migrations/0005_audit_outbox.sql) creates the kit's `outbox` table
(`outboxTableSql()` of kit 0.3.0, read and written by the kit only, so not in `schema.ts`).
[`0006_session_view_as.sql`](migrations/0006_session_view_as.sql) adds the view-as columns of
`sessions` (nullable, no rewrite). Ids are UUID v7 generated by the application.

```mermaid
erDiagram
  organizations ||--o{ memberships : has
  users ||--o{ memberships : has
  users ||--o{ sessions : opens
  organizations |o--o{ sessions : "active org"
  sessions ||--o{ refresh_tokens : "token family"
  users ||--o{ password_reset_tokens : receives
  organizations ||--o{ membership_invitations : invites
  users ||--o{ membership_invitations : "is invited"
  organizations ||--o{ api_keys : owns
  users |o--o{ api_keys : created
```

| Table                    | Columns (essentials)                                                                                                                                                                                                                                                             | Constraints and indexes                                                                                                                   |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `organizations`          | `id`, `name`, `slug`, `kind`, `created_at`, `updated_at`                                                                                                                                                                                                                         | `slug` unique (DNS label pattern), `kind` ∈ shipping_company/authority/platform/research                                                  |
| `users`                  | `id`, `email`, `name`, `password_hash` (PHC argon2id), `status`, `mfa_enabled`, `mfa_secret_enc`, `last_login_at`, `is_platform_admin`, timestamps                                                                                                                               | unique index on `lower(email)`; active ⇒ password; MFA enabled ⇒ secret                                                                   |
| `memberships`            | `user_id`, `org_id`, `role`, `created_at`                                                                                                                                                                                                                                        | PK `(user_id, org_id)`, role ∈ org_admin/fleet_manager/authority/viewer, index `(org_id, role)`                                           |
| `sessions`               | `id` (= refresh token family), `user_id`, `org_id` (active org; the viewed one during a view), `created_at`, `last_used_at`, `revoked_at`, `ip` (`inet`), `user_agent`, `view_as_role`, `view_as_started_at`, `view_as_return_org_id` (`0006`)                                   | partial indexes on active sessions per user and per org; view role ∈ org roles, role and start set together, return org only in a view    |
| `refresh_tokens`         | `id`, `session_id`, `token_hash` (SHA-256 hex), `expires_at`, `used_at`, `created_at`                                                                                                                                                                                            | `token_hash` unique, cascade with the session                                                                                             |
| `password_reset_tokens`  | `id`, `user_id`, `token_hash`, `purpose` (`reset` \| `invite`; only `reset` is issued, see invitations), `expires_at`, `used_at`                                                                                                                                                 | `token_hash` unique, partial index of open tokens                                                                                         |
| `membership_invitations` | `id`, `org_id`, `user_id`, `role`, `name` (typed by the inviter), `invited_by`, `token_hash` (SHA-256 hex), `expires_at`, timestamps                                                                                                                                             | `token_hash` unique, one invitation per `(org_id, user_id)`; the membership is written on acceptance                                      |
| `api_keys`               | `id`, `org_id`, `name`, `prefix` (`sk_<id>`), `key_hash` (SHA-256 hex), `scopes text[]`, `created_by`, `last_used_at`, `revoked_at`, `created_at`, `expires_at`, `rotated_at`, `previous_key_hash` + `previous_key_expires_at` (replaced secret and the end of its grace period) | `prefix` unique, scopes ⊆ `ais:ingest`/`telemetry:ingest`/`ais:read`, previous hash and its end set together                              |
| `signing_keys`           | `kid` (RFC 7638 thumbprint), `algorithm` (`EdDSA`), `public_jwk jsonb`, `private_key_enc` (`v1.<iv>.<tag>.<ciphertext>`), `status`, `created_at`, `retired_at`                                                                                                                   | at most one `active` key (partial unique index), public JWK without `d`                                                                   |
| `audit_logs`             | `id` (envelope id), `at`, `source`, `actor_type`, `actor_id`, `org_id`, `action`, `target_type`, `target_id`, `ip`, `user_agent`, `meta jsonb`, `recorded_at`, `actor_name`, `actor_email`, `org_name`, `target_label` (captured when written/stored; `NULL` for 0.1.0 rows)     | **hypertable** on `at` (7-day chunks), PK `(at, id)`, compressed after **7 days** (`segmentby org_id`), retention **2 years**             |
| `outbox`                 | `id` (= envelope id, `Nats-Msg-Id`), `seq`, `type` (`audit.recorded.v1`), `entity_key` (`NULL`: unordered), `data jsonb`, `created_at`, `attempts`, `next_attempt_at`, `last_error` (sanitized), `published_at`, `failed_at`                                                     | the kit's per-key outbox (`0005`); published rows are deleted after **1 hour**, rows that can never be published are parked (`failed_at`) |

Valkey (prefix `auth:`): rate limiter windows `ratelimit:<limiter>:<key>` (e-mail keys are
SHA-256-truncated, never in clear) and single-use markers `mfa:used:<userId>:<step>`,
`mfa:challenge:<jti>`. Housekeeping deletes ended sessions, expired refresh tokens, expired reset
tokens and expired invitations 30 days after they ended, and forgets the hashes of rotated API key
secrets once their grace period is over (hourly).

## API

Public routes live under `/api/v2` (Swagger UI `/docs`, JSON `/openapi.json`, committed as
[`openapi.json`](openapi.json)); errors are RFC 9457 problem details. Lists are page-based
(`page` ≤ 1 000 000, `pageSize` ≤ 100) except the audit log (cursor, `limit` ≤ 500). Path ids are
validated per segment: a malformed `:id` answers `400 VALIDATION_FAILED` with the parameter as
`field` (kit `@UuidParam()`). The refresh cookie is the declared security scheme `refreshCookie`
(`apiKey` in the cookie `aisits_rt`) of refresh and logout.

| Method   | Path                                                                                                       | Permission                                                                   | What                                                                                                                                                                                             |
| -------- | ---------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `POST`   | `/api/v2/auth/login`                                                                                       | public, throttled                                                            | `{ accessToken, expiresIn, user, memberships, activeOrgId }` + cookie, or `{ mfaRequired: true, mfaToken }`                                                                                      |
| `POST`   | `/api/v2/auth/mfa/verify`                                                                                  | public, throttled                                                            | `{ mfaToken, code }` → login response + cookie                                                                                                                                                   |
| `POST`   | `/api/v2/auth/refresh`                                                                                     | public, `aisits_rt` cookie (`refreshCookie`), Origin check                   | `{ accessToken, expiresIn }` + rotated cookie                                                                                                                                                    |
| `POST`   | `/api/v2/auth/logout`                                                                                      | public, cookie, Origin check                                                 | `204`, revokes the session, clears the cookie                                                                                                                                                    |
| `POST`   | `/api/v2/auth/switch-org`                                                                                  | signed-in user (member, or super_admin)                                      | `{ orgId }` → `{ accessToken, expiresIn, activeOrgId }`; `409 VIEW_AS_ACTIVE` while the session is a view                                                                                        |
| `POST`   | `/api/v2/auth/view-as`                                                                                     | `super_admin` (kit `@RequirePlatformAdmin()`; a view's token gets `403`)     | `{ orgId, role }` (`org_admin` \| `fleet_manager` \| `authority` \| `viewer`) → `{ accessToken, expiresIn, activeOrgId, viewAs }`: the session becomes a view (see _View-as_ below)              |
| `POST`   | `/api/v2/auth/view-as/exit`                                                                                | signed-in user (any token of a view's session)                               | → `{ accessToken, expiresIn, activeOrgId, viewAs: null }`: the own access again, same session; `409 VIEW_AS_NOT_ACTIVE` without a view                                                           |
| `POST`   | `/api/v2/auth/password/forgot`                                                                             | public, throttled                                                            | `{ email, locale? }` → always `202`; e-mails a reset link (30 min)                                                                                                                               |
| `POST`   | `/api/v2/auth/password/reset`                                                                              | public, throttled per IP (failures)                                          | `{ token, password }` → `204`; also accepts invitations (writes the membership); revokes every session                                                                                           |
| `POST`   | `/api/v2/auth/password/change`                                                                             | signed-in user                                                               | `{ currentPassword, newPassword }` → `204`; revokes the other sessions                                                                                                                           |
| `POST`   | `/api/v2/auth/mfa/setup`                                                                                   | signed-in user                                                               | `{ secret, otpauthUrl }` (pending until enabled)                                                                                                                                                 |
| `POST`   | `/api/v2/auth/mfa/enable` / `.../mfa/disable`                                                              | signed-in user                                                               | `{ code }` → `204`                                                                                                                                                                               |
| `GET`    | `/api/v2/auth/sessions`                                                                                    | signed-in user                                                               | own active sessions (`current` flag)                                                                                                                                                             |
| `DELETE` | `/api/v2/auth/sessions/:id`                                                                                | signed-in user                                                               | revoke one own session                                                                                                                                                                           |
| `POST`   | `/api/v2/auth/keys/rotate`                                                                                 | `super_admin` (kit `@RequirePlatformAdmin()`: `403 PLATFORM_ADMIN_REQUIRED`) | `{ kid, previousKid, createdAt }`                                                                                                                                                                |
| `GET`    | `/api/v2/auth/verify`                                                                                      | public route, validates the bearer token and that its session is active      | `200` with `X-User-Id`, `X-Org-Id`, `X-Roles` (Traefik `forwardAuth`), else `401` (also for the token of an ended session)                                                                       |
| `GET`    | `/api/v2/auth/methodology`                                                                                 | signed-in user                                                               | catalog methods implemented here (none, see below)                                                                                                                                               |
| `GET`    | `/.well-known/jwks.json`                                                                                   | public                                                                       | active + retiring public keys (`Cache-Control: max-age=60`)                                                                                                                                      |
| `GET`    | `/api/v2/me`                                                                                               | signed-in user                                                               | profile, memberships, active org, roles, permissions (of the token), `viewAs` (the session's view or `null`)                                                                                     |
| `PATCH`  | `/api/v2/me`                                                                                               | signed-in user                                                               | `{ name }`                                                                                                                                                                                       |
| `GET`    | `/api/v2/organizations?search&kind`                                                                        | `org:manage`                                                                 | all organizations, each with `memberCount` and `apiKeyCount` (keys that work now)                                                                                                                |
| `GET`    | `/api/v2/organizations/stats?search`                                                                       | `org:manage`                                                                 | `{ total, byKind: { shipping_company, authority, platform, research } }` over every page                                                                                                         |
| `POST`   | `/api/v2/organizations`                                                                                    | `org:manage`                                                                 | `{ name, slug?, kind }` (slug derived from the name when omitted)                                                                                                                                |
| `GET`    | `/api/v2/organizations/:id`                                                                                | `org:manage`, or a member of the organization                                | others get `404`                                                                                                                                                                                 |
| `PATCH`  | `/api/v2/organizations/:id`                                                                                | `org:manage`                                                                 | `{ name?, slug?, kind? }`; the platform org keeps its kind, no kind change may strand roles of members or pending invitations (`409`)                                                            |
| `DELETE` | `/api/v2/organizations/:id`                                                                                | `org:manage`                                                                 | deletes memberships and API keys, revokes sessions; platform org protected                                                                                                                       |
| `GET`    | `/api/v2/organizations/:id/members`                                                                        | `user:manage` (own active org; super_admin any)                              | members with their role and status                                                                                                                                                               |
| `POST`   | `/api/v2/organizations/:id/members`                                                                        | `user:manage`                                                                | `{ email, name, role, locale? }` → `201` invitation (same answer for new and existing addresses); unknown e-mails get `invited` accounts; joins on acceptance; 4 e-mails/address/hour (`429`)    |
| `GET`    | `/api/v2/organizations/:id/invitations`                                                                    | `user:manage`                                                                | pending (and expired) invitations, newest first — only what the admin typed, plus `invitedByName`                                                                                                |
| `POST`   | `/api/v2/organizations/:id/invitations/:invitationId/resend`                                               | `user:manage`                                                                | `{ locale? }` (optional body) → `200` `SentInvitationDto`: a new link replaces the old one, role and name stay; same e-mail budget as `…/members` (`429`)                                        |
| `DELETE` | `/api/v2/organizations/:id/invitations/:invitationId`                                                      | `user:manage`                                                                | withdraw an invitation (`204`; its link stops working)                                                                                                                                           |
| `PATCH`  | `/api/v2/organizations/:id/members/:userId`                                                                | `user:manage`                                                                | `{ role }`; the last `org_admin` cannot be demoted                                                                                                                                               |
| `DELETE` | `/api/v2/organizations/:id/members/:userId`                                                                | `user:manage`                                                                | not the last `org_admin`; revokes the member's sessions in that org                                                                                                                              |
| `GET`    | `/api/v2/users?search&status&ids&orgId`                                                                    | `org:manage`                                                                 | user directory with memberships; `ids=a,b,c` (≤ 100) batch lookup, `orgId` = members of an organization                                                                                          |
| `PATCH`  | `/api/v2/users/:id`                                                                                        | `org:manage`                                                                 | `{ status: active \| disabled }`; disabling revokes every session                                                                                                                                |
| `GET`    | `/api/v2/api-keys?orgId&includeRevoked`                                                                    | `api_key:manage` (own active org; super_admin any)                           | keys without secrets                                                                                                                                                                             |
| `POST`   | `/api/v2/api-keys`                                                                                         | `api_key:manage`; `ais:ingest` only `super_admin`                            | `{ name, scopes, orgId?, expiresAt? }` → `{ apiKey: { …, key } }` (key shown once); `403 SCOPE_NOT_GRANTABLE`; `expiresAt`: UTC `…Z`, in the future                                              |
| `POST`   | `/api/v2/api-keys/:id/rotate`                                                                              | `api_key:manage`, scopes the caller may grant                                | `{ gracePeriodMin? }` (optional body; integer 0..10080, default 1440, `null` → `400`) → `200 { apiKey: { …, key } }`: same id and prefix, new secret; `409 API_KEY_INACTIVE` for revoked/expired |
| `DELETE` | `/api/v2/api-keys/:id`                                                                                     | `api_key:manage`                                                             | revoke (`404` for keys of other organizations)                                                                                                                                                   |
| `GET`    | `/api/v2/audit-logs?actorId&actorEmail&action&actionPrefix&targetType&targetId&orgId&from&to&cursor&limit` | `audit:read` (own active org; super_admin all)                               | newest first, default range 30 days; records carry `actorName`, `actorEmail`, `orgName`, `targetLabel`                                                                                           |
| `GET`    | `/api/v2/audit-logs/actions?actionPrefix&orgId&from&to`                                                    | `audit:read` (same scope)                                                    | `{ data: [{ action, count, lastAt }] }`: distinct actions of the range (default 30 days, ≤ 366 days), by action, ≤ 500                                                                           |
| `GET`    | `/api/v2/audit-logs.csv?…` (the filters of `/audit-logs`)                                                  | `audit:read` (same scope)                                                    | streamed RFC 4180 export, newest first, `Content-Disposition: attachment; filename="audit-logs-<orgId\|all>-<from>_<to>.csv"`                                                                    |
| `POST`   | `/internal/api-keys/introspect`                                                                            | `X-Internal-Token` (not routed by the gateway)                               | `{ key }` → `{ active: true, keyId, orgId, scopes, name }` \| `{ active: false }`                                                                                                                |
| `GET`    | `/health/live`, `/health/ready`, `/metrics`                                                                | public, not routed by the gateway                                            | liveness, readiness (database, NATS, Valkey), Prometheus                                                                                                                                         |

**Rules** (spec §8, §13.1):

- Passwords: argon2id m = 19 456 KiB, t = 2, p = 1; ≥ 10 characters with a letter and a digit
  (≤ 128); hashes with other parameters are upgraded at the next login. Unknown e-mails hash a
  dummy password and answer the same `401 INVALID_CREDENTIALS` as wrong passwords.
- Throttles (Valkey, reserved before the check, refunded on success): **5 failed logins / 15 min
  per e-mail**, **20 / 15 min per IP** (also counts MFA codes), 5 failed MFA codes / 15 min per
  account, 5 wrong current passwords / 15 min per account, 10 forgot-password requests / 15 min per
  IP (`429`), 3 reset e-mails / hour per address (silently skipped), 10 failed resets or invitation
  acceptances (bad links, disabled accounts) / 15 min per IP, 4 invitation e-mails / hour per
  address and organization (the invitation and 3 more — resends, invitations of the pending
  address again, a new invitation after a withdrawal; counted only once the invitation is found in
  the organization, so ids of other tenants' invitations cannot use up their budget).
  Exhausted limits answer `429 RATE_LIMITED` with `Retry-After`. The client IP is `request.ip`
  (from `TRUSTED_PROXIES`) normalized by the kit's `clientIp` (`clientInfo` in
  [`principals.ts`](src/common/principals.ts), the rule audit records get too): ports, brackets and
  IPv6 zone ids are stripped, anything that is not an address becomes `null` (session `ip` null,
  throttle key `unknown`) — a malformed `X-Forwarded-For` never breaks a sign-in.
- Reset links and invitations are checked (format, then an indexed lookup) **before** the
  argon2id hash is computed, so anonymous garbage costs no hashing on the libuv pool that login
  shares. The password write runs with the token and the user row locked (`FOR UPDATE`) and only
  `WHERE status <> 'disabled'`; disabling an account locks the row too, so a reset or acceptance
  racing a disable can never re-enable it. The login rehash is a compare-and-set on the old hash.
- Refresh cookie `aisits_rt`: `HttpOnly; Secure` (`COOKIE_SECURE`); `SameSite=Strict;
Path=/api/v2/auth; Max-Age=30d`; the token is 256 random bits stored as SHA-256. Every refresh
  consumes the token and issues its successor; presenting a consumed token revokes the family
  (`401 REFRESH_TOKEN_REUSED`). Refresh and logout refuse an `Origin` outside `CORS_ORIGINS` /
  `PUBLIC_BASE_URL` (`403 ORIGIN_NOT_ALLOWED`). A failed refresh clears the cookie only when it
  ends the session (`INVALID_REFRESH_TOKEN`, `REFRESH_TOKEN_REUSED`, `ACCOUNT_DISABLED`); on a
  transient failure (database down, no signing key) the cookie is kept, and since the new access
  token is signed before the rotation commits, the retry with the same cookie succeeds.
- Access tokens: EdDSA, `kid` header, 15 min, claims `iss, aud, sub, sid, org, roles, email, name,
typ="access", iat, exp` (a view's tokens add `act`, below); roles are recomputed from the
  memberships at every refresh and switch (a view keeps its role). Membership changes do not
  invalidate issued access tokens (short TTL) but removal revokes the member's refresh sessions in
  that organization.
- **View-as** (0.2.2): a super admin — the token's `super_admin` role, and `users.is_platform_admin`
  re-checked — turns their session into a view of one existing organization
  (`POST /auth/view-as { orgId, role }`) as `org_admin`, `fleet_manager`, `viewer`, or `authority`
  in organizations of kind `authority` only (`422 ROLE_NOT_GRANTABLE`, as for memberships); never
  `super_admin` (`400`). The view is state of the session (`sessions.view_as_*`): the token of the
  start and every refresh until `POST /auth/view-as/exit` carry exactly `roles: [<role>]` and
  `org: <orgId>`, so this service, every other service (kit guard and tenancy rules) and the
  gateway's `forwardAuth` enforce that role — a true preview, not a UI switch. `sub` stays the
  super admin's own user id, so every service's audit records name the real person, and
  `act: { sub }` (the RFC 8693 actor claim) names them again; the contracts claim schema strips
  claims it does not know, so services and the web app accept it unchanged and it grants nothing.
  Views do not nest: a view's token is no platform admin (`403 PLATFORM_ADMIN_REQUIRED`), and a
  session that already is a view answers `409 VIEW_AS_ACTIVE` (exit first); `POST
/auth/switch-org` answers `409 VIEW_AS_ACTIVE` too (a member of one organization cannot switch
  either). The exit, with any token of the session, makes the organization active before the view
  active again — none when there was none or it has been deleted since, also while the exit runs
  — with the roles the account holds there now; it records `auth.view_as.end`. A refresh keeps a view only while the
  account is a platform admin (otherwise it revokes the session, like a removed membership). A
  view ends with its session (sign-out, revocation, disabled account, deleted viewed
  organization); start and exit never touch the refresh cookie. `GET /me` reports the session's
  view (`viewAs`: role, organization, the `realRoles` the exit restores, `returnOrgId`,
  `startedAt`) for the web app's banner and exit button, while its `roles` and `permissions` stay
  those of the presented token. A view previews permissions, it is no sandbox: what the viewed
  role may change (member invitations, API keys, …) is changed for real and recorded under the
  super admin's id, so the web app's banner must say so; a read-only preview would need a claim
  other services can refuse writes on, i.e. a contracts release. Start and exit
  revoke no token: the super admin's earlier tokens keep their claims until they expire (the web
  app replaces its token with the answer), and so do a view's after the exit. Start, exit and
  switch-org issue a new access token of the session from an access token, like switch-org always
  did; a revoked session's tokens are refused on this service's routes, so none of them outlives
  the session here. **Accepted risk:** since the exit takes any token of the session, whoever
  holds a view's token (e.g. a leaked `roles: [viewer]` one) can trade it for the account's own
  access — `super_admin` — for the rest of the session, as switch-org has always traded any token
  of a session for another organization's. It never yields more than the account holds now (the
  exit recomputes the roles from the database: a demoted admin gets no `super_admin` back), and
  binding the exit to the refresh cookie would not stop a same-origin script, which can call the
  refresh with the cookie anyway.
- Signing keys: Ed25519, generated on first boot when none is active (advisory lock), private JWK
  sealed with AES-256-GCM (key from `KEY_ENCRYPTION_SECRET` via HKDF-SHA256, random 12-byte IV,
  tag stored, bound to the kid). Rotation demotes the active key to `retiring` (still in the
  JWKS); a job (every minute) retires keys whose successor is older than `ACCESS_TOKEN_TTL` + 30 s
  clock tolerance + 30 s key cache refresh. Replicas reload keys every 30 s.
- MFA: TOTP SHA-1, 6 digits, 30 s, ±1 step; the secret is sealed like the signing keys (bound to
  the user id); every accepted code is single use; the 5-minute MFA token is a JWT with audience
  `<AUTH_AUDIENCE>:mfa` and `typ="mfa"` (never accepted as an access token), single use.
- Members: `org_admin`s manage their active organization only, super admins every organization;
  `authority` can only be granted in organizations of kind `authority`; an organization always keeps
  one `org_admin`. Nobody is attached without consent: `POST …/members` records an invitation (and
  an `invited` account for unknown addresses) and e-mails the link; the membership is written when
  the invitee accepts it with `POST /auth/password/reset` (an existing account chooses its password
  again, like a reset — the mailbox owner proves control the same way). Until then the
  organization sees only what its admin typed — the answer, `GET …/invitations` and the audit
  record (target `membership_invitation`) are identical for new and existing addresses, so an
  admin cannot enumerate accounts, names, MFA or sign-in facts of other tenants.
- API keys: managed by `org_admin`s of the key's organization or super admins; **`ais:ingest` is
  granted by super admins only** (`403 SCOPE_NOT_GRANTABLE`): the ingestor accepts any key with the
  scope whatever its organization, and the AIS feed is shared by every tenant (§8.5), so a tenant
  key could fake positions that raise other tenants' alerts and feed their CII. `org_admin`s grant
  `telemetry:ingest` (checked against the key's organization by the telemetry service) and
  `ais:read`. Introspection updates `last_used_at` at most once per minute. A key with `expiresAt`
  is inactive from then on (`status: expired`); `expiresAt` is an ISO-8601 UTC timestamp with
  seconds and `Z` (`2027-01-01T00:00:00Z`, contracts `isIsoDateTime`, like the kit's `from` / `to`)
  in the future — week or ordinal dates, the basic format, signed years, offsets, times without a
  zone and `null` answer `400 VALIDATION_FAILED` (`field: expiresAt`). **Rotation** gives a key a
  new secret and keeps its id and prefix (telemetry binds devices to the key id), so a device only
  swaps the secret; the replaced secret keeps working for `gracePeriodMin` minutes (an integer,
  default 24 h, at most 7 days, 0 = at once; `null` answers `400` instead of replacing the
  default) and rotating again during a grace period ends the older secret at once (one replaced
  secret at most). Rotating needs the right to create the key: an `org_admin` cannot rotate an
  `ais:ingest` key (`403 SCOPE_NOT_GRANTABLE`), revoked or expired keys answer
  `409 API_KEY_INACTIVE`. Other services cache an active introspection for 60 s, so a revocation,
  an expiry or the end of a grace period takes up to that long to reach them. Hashes come from
  contracts `hashApiKey` (SHA-256 hex, the definition every verifier shares).
- Audit records: each record stores the names of the actor (user name and e-mail, or the API
  key's name; `null` for `system`), of the organization and a target label (this service's
  targets from its tables: users `Name <e-mail>`, organizations, API keys `Name (sk_<id>)`,
  invitations by address). Names a producer captured when it wrote the record travel in
  `audit.recorded.v1` `labels` (contracts 0.4.1) and win over the names as they are when the record
  arrives: from other services only `labels.targetLabel`, and only for target types this service
  does not own (a service cannot name auth's users, organizations, keys or invitations, nor an
  actor or organization); from this service every name. This service's own records carry all four
  names read when they are written, in the transaction of the change they describe
  (`Transactions`; deletions are recorded before the row goes), so renames, deletions and a relay
  or consumer backlog (NATS outage, lag) do not change them. Names a record does not state are
  resolved when it arrives (a rename or deletion before that shows the new name or none); a
  foreign target without `labels.targetLabel` falls back to the producer's `meta.targetLabel`, else
  `meta.name`. Records written by auth 0.2.0 carry their names in `meta.auditLabels` instead, which
  the consumer still stores as the names and drops from `meta`. Rows of 0.1.0 have no stored
  names: the API shows the
  current names of their actor and organization (no target label). `actorEmail` filters on the
  same value, case-insensitively; `actionPrefix` matches literally (`_` and `%` are no
  wildcards). The CSV export prefixes cells
  that start with `=`, `+`, `-`, `@`, tab or CR with an apostrophe (OWASP CSV injection), sends
  `Cache-Control: no-store`, reads keyset batches of 1 000 rows as the client consumes them and
  aborts the connection when a batch fails mid-transfer (a cut file never looks complete).

**Error codes** (besides the shared `VALIDATION_FAILED`, `UNAUTHORIZED`, `FORBIDDEN`,
`RATE_LIMITED`, `SERVICE_UNAVAILABLE`, `INTERNAL_ERROR`): `INVALID_CREDENTIALS`,
`ACCOUNT_DISABLED`, `INVALID_MFA_CODE`, `INVALID_REFRESH_TOKEN`, `REFRESH_TOKEN_REUSED`,
`ORIGIN_NOT_ALLOWED`, `INVALID_TOKEN`, `USER_NOT_FOUND`, `ORGANIZATION_NOT_FOUND`,
`MEMBER_NOT_FOUND`, `SESSION_NOT_FOUND`, `API_KEY_NOT_FOUND`, `API_KEY_INACTIVE` (409, with
`reason` revoked/expired), `SCOPE_NOT_GRANTABLE` (403),
`MEMBER_ALREADY_EXISTS`, `INVITATION_NOT_FOUND`, `INVITATION_CONFLICT` (409, retry),
`LAST_ORG_ADMIN`, `ORGANIZATION_SLUG_TAKEN`, `ORGANIZATION_PROTECTED`, `ORGANIZATION_KIND_CONFLICT`,
`ROLE_NOT_GRANTABLE` (422), `NOT_A_MEMBER`, `CANNOT_CHANGE_OWN_STATUS`,
`INVALID_STATUS_TRANSITION`, `MFA_ALREADY_ENABLED`, `MFA_NOT_ENABLED`, `MFA_SETUP_REQUIRED`,
`ORGANIZATION_REQUIRED`, `VIEW_AS_ACTIVE` (409), `VIEW_AS_NOT_ACTIVE` (409) (see
[`src/common/errors.ts`](src/common/errors.ts)); `PLATFORM_ADMIN_REQUIRED` (403) is the kit's.

## Events

| Direction | Stream (role)                  | Subject           | Type                        | Consumer / notes                                                                                                                                                                    |
| --------- | ------------------------------ | ----------------- | --------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| produces  | `NOTIFY` (work queue, ensured) | `notify.email.v1` | `notify.email.requested.v1` | consumed by `notification-email`; templates `password_reset`, `account_invite`; links carry the token in the URL fragment                                                           |
| produces  | `AUDIT` (ensured)              | `audit.v1.auth`   | `audit.recorded.v1`         | own security events through the transactional outbox (kit `AuditService.enqueue`, relayed by `OutboxRelay`); `auth.login.failed` best effort                                        |
| consumes  | `AUDIT`                        | `audit.v1.>`      | `audit.recorded.v1`         | durable **`auth-audit`** → `audit_logs` with captured names (idempotent: `ON CONFLICT (at, id) DO NOTHING`, concurrency 4); never-storable records → `dlq.AUDIT.auth-audit` at once |

Audited actions of this service: `auth.login.succeeded`, `auth.login.failed`, `auth.logout`,
`auth.refresh.reuse_detected`, `auth.session.revoke`, `auth.session.switch_org`,
`auth.view_as.start` (`meta.role`) and `auth.view_as.end` (`meta.role`, `meta.startedAt`,
`meta.reason`: `exit` or `logout`) — both in the viewed organization (target `session`), so its
`audit:read` holders see who viewed it, and naming no other organization (neither the one the
super admin came from nor the one they return to: another tenant's id is none of those readers'
business); a view that ends with its session otherwise (revocation, password reset, disabled
account, deleted organization, expiry) gets no end record of its own —,
`auth.password.change`, `auth.password.reset`, `auth.password.reset_request`,
`auth.invite.accept` (with the joined `orgId`), `auth.mfa.enable`, `auth.mfa.disable`,
`auth.signing_key.rotate`, `membership.invite`, `membership.invite.resend` and
`membership.invite.cancel` (target `membership_invitation`, never the invited account),
`membership.update`, `membership.delete`, `api_key.create` (with `expiresAt`), `api_key.rotate`
(with `gracePeriodMin`), `api_key.revoke`, `organization.create`, `organization.update`,
`organization.delete`, `user.update`, `user.status.update`, `platform.bootstrap`.
`pnpm seed:demo` audits what it creates (`organization.create`, `user.create`,
`membership.create`, `api_key.create`, actor `system`, `meta.seed = "demo"`) by writing the
records (with their names) into `audit_logs` in the seed transaction — the CLI runs without NATS.
E-mail payloads, tokens and password hashes are never logged: the kit sanitizes database errors in
logs, problem details and DLQ headers (the driver's primary message, the SQLSTATE and the SQL text,
never the bound values or the `DETAIL` line); code that logs such an error itself logs
`{ err: sanitizeError(e) }` — the CLIs too: a failure of `pnpm rotate:key-secret` or
`pnpm seed:demo` is logged sanitized and exits with `1` (`src/common/cli.ts`), so a failed
re-seal never prints the new sealed MFA secret, nor a failed seed the argon2id hash it bound.

The audit consumer keeps every valid event it can: characters PostgreSQL refuses (U+0000 in `text`
and `jsonb`, lone UTF-16 surrogates in `jsonb`) are replaced with U+FFFD and `meta` nested deeper
than 32 levels is truncated. A record the database still rejects for a reason inherent to it —
SQLSTATE class `22` (data exception), `23` (constraint violation) or `54` (program limit, e.g. a
target id far above the btree index limit of 2704 bytes) — is dead-lettered at its first delivery
with `DeadLetterError` (copied to `dlq.AUDIT.auth-audit` with the `Ais-Its-Dlq-*` headers, then
acknowledged; `aisits_auth_audit_logs_persisted_total{outcome="dead_letter"}`), instead of being
retried until `maxDeliver`. Transient failures (connection loss, timeouts, serialization failures,
a full disk) are retried with backoff.

## Configuration

Every variable is listed with its development default in [`.env.example`](.env.example); the
service refuses to start on invalid values and prints every problem (names and reasons, never
values).

| Variable                                              | Default                                              | Notes                                                                                                                                                                                                                                                          |
| ----------------------------------------------------- | ---------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `NODE_ENV`                                            | `development`                                        | `development` \| `test` \| `production`                                                                                                                                                                                                                        |
| `SERVICE_NAME` / `SERVICE_VERSION`                    | `auth` / `package.json` version                      | logs, metrics, event `source`, `audit.v1.auth`                                                                                                                                                                                                                 |
| `HOST` / `PORT`                                       | `0.0.0.0` / `3001`                                   |                                                                                                                                                                                                                                                                |
| `LOG_LEVEL` / `LOG_PRETTY`                            | `info` / `true` in development                       | pino; secrets, cookies and tokens are redacted                                                                                                                                                                                                                 |
| `SHUTDOWN_TIMEOUT_MS`                                 | `30000`                                              | graceful shutdown deadline                                                                                                                                                                                                                                     |
| `DATABASE_URL`                                        | `postgres://auth_svc:auth_svc@localhost:5432/aisits` | required in production                                                                                                                                                                                                                                         |
| `DATABASE_SCHEMA`                                     | `auth`                                               | `search_path=auth,public`                                                                                                                                                                                                                                      |
| `DATABASE_POOL_MAX` / `DATABASE_STATEMENT_TIMEOUT_MS` | `10` / `30000`                                       |                                                                                                                                                                                                                                                                |
| `DB_MIGRATE_ON_BOOT`                                  | `true`                                               | also `pnpm migrate`                                                                                                                                                                                                                                            |
| `NATS_URL`                                            | `nats://localhost:4222`                              | comma separated list allowed                                                                                                                                                                                                                                   |
| `NATS_USER` / `NATS_PASSWORD`                         | unset                                                | NATS credentials (secret; or `NATS_TOKEN`, `NATS_CREDS_FILE`, `NATS_NKEY_SEED`; kit 0.3.2); production: required (warning at connect otherwise, unless `NATS_ALLOW_ANONYMOUS=true` for a bus protected otherwise)                                              |
| `NATS_TLS_CA_FILE`                                    | unset                                                | CA bundle of the NATS server certificate (`tls://` URLs with a private CA)                                                                                                                                                                                     |
| `NATS_DURABLE_PREFIX`                                 | empty                                                | prefix of durable names (test suites)                                                                                                                                                                                                                          |
| `REDIS_URL`                                           | `redis://localhost:6379`                             | throttles and single-use MFA markers                                                                                                                                                                                                                           |
| `AUTH_ISSUER` / `AUTH_AUDIENCE`                       | `ais-its-auth` / `ais-its-api`                       | `iss` / `aud` of issued tokens (MFA tokens: `<aud>:mfa`)                                                                                                                                                                                                       |
| `AUTH_JWKS_URL` / `AUTH_INTERNAL_URL`                 | `http://localhost:3001/…`                            | read by the kit for other services; unused here (local key resolver, no API-key routes)                                                                                                                                                                        |
| `INTERNAL_TOKEN`                                      | `dev-internal-token-change-me`                       | `X-Internal-Token` of `/internal/*`; ≥ 16 characters and not the default in production                                                                                                                                                                         |
| `CORS_ORIGINS`                                        | `http://localhost:5173,http://localhost:8000`        | CORS and the Origin allow-list of refresh/logout                                                                                                                                                                                                               |
| `PUBLIC_BASE_URL`                                     | `http://localhost:8000`                              | base of e-mail links (`/reset-password#token=…`, `/accept-invite#token=…`); its origin is allowed too                                                                                                                                                          |
| `TRUSTED_PROXIES`                                     | `loopback,linklocal,uniquelocal`                     | whose `X-Forwarded-For` sets the client IP (per-IP throttles, sessions, audit). **Production: the gateway's address or CIDR only** (Helm/compose); with the default any client on a private network chooses its own IP, and the service logs a warning at boot |
| `OTEL_EXPORTER_OTLP_ENDPOINT`                         | unset                                                | OTLP/HTTP tracing when set                                                                                                                                                                                                                                     |
| `KEY_ENCRYPTION_SECRET`                               | development value                                    | **32+ characters**; master secret sealing signing keys and MFA secrets; refused default in production                                                                                                                                                          |
| `KEY_ENCRYPTION_SECRET_PREVIOUS`                      | unset                                                | the old secret while rotating it (values it sealed still open; `pnpm rotate:key-secret` re-seals them)                                                                                                                                                         |
| `ACCESS_TOKEN_TTL`                                    | `900`                                                | seconds (60..3600); also the retirement grace of rotated keys                                                                                                                                                                                                  |
| `REFRESH_TOKEN_TTL_DAYS`                              | `30`                                                 | days (1..365); cookie `Max-Age` and sliding token expiry                                                                                                                                                                                                       |
| `COOKIE_SECURE`                                       | `true` in production, else `false`                   | `Secure` attribute of `aisits_rt`                                                                                                                                                                                                                              |
| `BOOTSTRAP_ADMIN_EMAIL` / `BOOTSTRAP_ADMIN_PASSWORD`  | `admin@ais-its.local` / `ChangeMe123!`               | super admin of an empty database; the default password is refused in production                                                                                                                                                                                |
| `PASSWORD_RESET_TTL_MIN`                              | `30`                                                 | reset link validity, minutes                                                                                                                                                                                                                                   |
| `INVITE_TTL_HOURS`                                    | `168`                                                | invitation link validity, hours                                                                                                                                                                                                                                |
| `EMAIL_DEFAULT_LOCALE`                                | `id`                                                 | `id` \| `en`, when a request names none                                                                                                                                                                                                                        |
| `SEED_DEMO_PASSWORD`                                  | `DemoPass2026`                                       | password of the users created by `pnpm seed:demo`                                                                                                                                                                                                              |
| `SEED_DEMO_ALLOW_PRODUCTION`                          | `false`                                              | `pnpm seed:demo` refuses `NODE_ENV=production` unless `true` **and** `SEED_DEMO_PASSWORD` is not the default                                                                                                                                                   |

## Local development

Requirements: Node.js 24 (`.nvmrc`), pnpm 10 (`corepack enable`), Docker. `@darmawanweb/*`
packages come from GitHub Packages: map the scope once in `~/.npmrc` (never in this repository).

```bash
pnpm install
cp .env.example .env
pnpm --dir ../.. infra:up      # postgres, nats, valkey, mailpit … (central repository)
pnpm dev                       # watch mode; first boot creates the signing key and the super admin
pnpm build && pnpm seed:demo   # optional: demo organizations, one user per role, two API keys

curl -s localhost:3001/health/ready
curl -s -c jar -H 'content-type: application/json' \
  -d '{"email":"admin@ais-its.local","password":"ChangeMe123!"}' localhost:3001/api/v2/auth/login
curl -s -b jar -X POST localhost:3001/api/v2/auth/refresh       # rotates the cookie in "jar"
open http://localhost:3001/docs                                  # Swagger UI
```

| Script                                          | What                                                                                                                                                                            |
| ----------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pnpm dev`                                      | watch mode (`nest start --watch --builder swc`)                                                                                                                                 |
| `pnpm build` / `pnpm start` / `pnpm start:prod` | compile with `tsc` to `dist/` / run it / run with `NODE_ENV=production`                                                                                                         |
| `pnpm migrate`                                  | apply `migrations/` (also on boot when `DB_MIGRATE_ON_BOOT=true`)                                                                                                               |
| `pnpm seed:demo`                                | (after `pnpm build`) idempotent, audited demo data, prints the users and the API keys once; refused in production without `SEED_DEMO_ALLOW_PRODUCTION=true` and an own password |
| `pnpm rotate:key-secret`                        | (after `pnpm build`) re-seals signing keys and MFA secrets from `KEY_ENCRYPTION_SECRET_PREVIOUS` to `KEY_ENCRYPTION_SECRET`                                                     |
| `pnpm openapi` / `pnpm openapi:check`           | write / verify `openapi.json` without any infrastructure                                                                                                                        |
| `pnpm test` / `pnpm test:int` / `pnpm test:all` | unit / integration (Docker) / both                                                                                                                                              |
| `pnpm lint` / `pnpm typecheck` / `pnpm format`  | ESLint, `tsc --noEmit`, Prettier                                                                                                                                                |

## Testing

- **Unit** (`src/**/*.spec.ts`, no Docker): password policy and hashing parameters, refresh
  rotation state machine, access rules (permissions, tenancy, last admin, grantable roles and API
  key scopes), secret box (AES-256-GCM/HKDF, tampering, binding, re-sealing) and the rotation
  fallback, API key generation/parsing/hashing (contracts `hashApiKey`), secret matching during a
  rotation's grace period and the key life cycle, TOTP (RFC 6238 vectors), origin policy, cookie
  attributes and which refresh failures clear the cookie, the client IP case table of
  `clientInfo`, storable audit text, audit labels (which sent `labels` are trusted from which
  source, stated `null`s, the 0.2.0 `meta.auditLabels` shape) and the never-storable SQLSTATE
  classes, the audit consumer (`labels` of other services for their own targets only, every name
  of own records, 0.2.0 records, duplicates, dead-lettering, transient retries), the session
  liveness check (cache time and size, forgotten sessions, database failures logged without bound
  values) and its interceptor, the methodology list (the 13 `security` methods of the catalog), the CSV export (quoting,
  formula neutralization, file name), audited transactions (`Transactions`: records on the
  transaction's connection with the names read in the transaction, the relay woken only after a
  commit that queued some, nothing queued after a rollback, savepoint steps released or undone
  with their records while the transaction goes on), the foreign key violation of
  `sessions.org_id` told apart from other failures (also sanitized), the CLI failure log (no sealed MFA
  secret, argon2id hash or other bound value in message or stack, exit code 1), the rotation
  grace period bounds, the kit's sanitization of failed `users` writes (no
  password hash), signing key life cycle, key material (RFC 8037 thumbprint vector), token service
  (claims, JWKS verification, rotation, MFA challenges, a view's `act` claim stripped by the
  contracts schema and the kit verifier with exactly the viewed role), view-as rules (who may start
  a view, in which order the refusals apply, `authority` only in authority organizations, the
  roles of a view's tokens and of other sessions, what keeps a view alive at a refresh, where the
  exit returns), the view-as audit entries (naming no other organization), the demo seed guard,
  configuration.
- **Integration** (`test/*.int.test.ts`): the real `AppModule` against `timescale/timescaledb-ha:pg17`,
  `nats:2.11-alpine` and `valkey/valkey:8-alpine` started once by
  [`test/support/global-setup.ts`](test/support/global-setup.ts); each file starts from emptied
  tables. Covered: health/migrations/hypertable policies, bootstrap, JWKS verification with `jose`,
  rotation and post-grace retirement, forwardAuth headers, login cookie flags, refresh rotation and
  reuse detection (the stolen family's access token refused by `/me` and `/auth/verify`), transient
  refresh failures keeping the cookie, logout (its access token refused), sessions, switch-org
  (also `404` for an organization whose deletion commits while the switch waits for it — a second
  connection holds the organization's row lock and deletes it once the switch waits),
  view-as (the start's token: exactly the viewed role and organization, `sub` and `act` the super
  admin, verified by the kit with the published JWKS and passed on by `/auth/verify`; a viewer
  view refused on the `org_admin`-only and platform routes of this service, an `org_admin` view
  confined to its organization and refused `ais:ingest`; refusals for non-admins, a withdrawn
  platform role, `super_admin` and unknown roles, unknown organizations, `authority` outside
  authority organizations, nested views and switch-org during a view; concurrent starts of one
  session; refreshes keeping the view; the exit restoring the super admin in the same session,
  also to no organization, after the former one was deleted or while it is being deleted (the same
  second-connection race); a view revoked at the refresh once the platform role is gone;
  `GET /me`; the `auth.view_as.*` records in the viewed organization's log, naming no other
  organization, also for a sign-out),
  sign-in with a malformed `X-Forwarded-For`, throttling (per e-mail and per IP), disabled
  accounts, MFA with real TOTP codes, forgot/reset (asserting the `NOTIFY` event, single use, no
  hashing for bad links, per-IP throttle, a reset racing a disable held by a second connection),
  password change, invitations (identical answers for new and existing addresses, nothing attached
  or revealed before acceptance, withdrawal), members and last-admin protection, API keys via
  `/internal` with `X-Internal-Token` (`ais:ingest` refused to `org_admin`s), API key expiry
  (`expiresAt` formats Date cannot read or would misread answer `400`) and rotation (both secrets
  during the grace period, bodiless and zero-grace rotations, `gracePeriodMin: null` refused with
  the old secret still working, scope and state checks, housekeeping), invitation resends (new
  link, old one dead, `invitedByName`, throttle) and the invitation e-mail budget (ids of another
  organization's invitations, invitations of a pending address again, withdraw and invite),
  organization counts and per-kind stats, the directory's `ids`/`orgId` filters,
  `PATCH { name: null }` and malformed path ids (`400` with `field`), the audit consumer
  (idempotent on redelivery, NUL characters, captured names of users, API keys, organizations and
  targets, names of the write time across a rename, a withdrawal and a deletion before the
  records are stored, the `labels.targetLabel` of another service in the list and the CSV export, a
  foreign label for a user of this service ignored, a record of auth 0.2.0 with its
  `meta.auditLabels`, the fallback for rows without names, a never-storable record dead-lettered at its first
  delivery), filters by action prefix and actor e-mail, the action facet, the streamed CSV export
  over several batches (headers, CORS exposure, tenancy), the audited demo seed, `GET /audit-logs`
  tenancy, `KEY_ENCRYPTION_SECRET` rotation, database error hygiene (a failed password write
  answers `500` and logs no argon2id hash; a duplicate e-mail held by a second connection answers
  `409 INVITATION_CONFLICT` and logs no address), the audit outbox (with the relay stopped, as
  during a NATS outage, a change's record waits in `outbox` and reaches `audit_logs` once relayed;
  a failed transaction leaves no record; failed sign-ins write no outbox row), and an OpenAPI
  document whose security names are all declared (`refreshCookie`) with the page maximum.

```bash
pnpm test
TESTCONTAINERS_RYUK_DISABLED=true pnpm test:int          # TEST_LOG_LEVEL=debug shows service logs
```

## Operations

- **Image** `ghcr.io/darmawanweb/ais-its-auth-service` (multi-stage `node:24-alpine`, non-root,
  production dependencies only, `HEALTHCHECK` on `/health/live`; about 460 MB uncompressed, 182 MB of it `node_modules`).
  [`.pnpmfile.cjs`](.pnpmfile.cjs) (the template's) keeps optional peers that pnpm would otherwise
  link to dev dependencies out of the production install: `typescript` (`@nestjs/swagger`) and
  `@grpc/grpc-js` / `@grpc/proto-loader` (`@nestjs/terminus`, satisfied in the dev tree by
  testcontainers' `dockerode`). Kit 0.3 declares no test packages as peers and no longer depends on
  `@opentelemetry/sdk-node`, so the image carries none of testcontainers, dockerode, ssh2,
  `@nestjs/testing`, pino-pretty, gRPC or protobufjs. Build with BuildKit secrets only:

  ```bash
  DOCKER_BUILDKIT=1 docker build --secret id=npmrc,src=$HOME/.npmrc -t ais-its-auth-service .
  # behind a TLS-intercepting proxy add the optional CA bundle (spec §11):
  DOCKER_BUILDKIT=1 docker build --network host --secret id=npmrc,src=$HOME/.npmrc \
    --secret id=ca,src=/path/to/ca-bundle.crt -t ais-its-auth-service .
  ```

- **Health**: `/health/live` (process), `/health/ready` (`database`, `nats` incl. the `auth-audit`
  consumer, `redis`); readiness is `503` while shutting down.
- **Metrics** (`/metrics`, prefix `aisits_`): HTTP RED and event metrics of the kit
  (`aisits_events_consumed_total{stream="AUDIT",consumer="auth-audit",outcome}`, …) plus
  `aisits_auth_logins_total{outcome}`, `aisits_auth_token_refreshes_total{outcome}` (watch
  `reuse_detected`), `aisits_auth_emails_requested_total{template,outcome}`,
  `aisits_auth_api_key_introspections_total{outcome}`,
  `aisits_auth_audit_logs_persisted_total{source,outcome}`,
  `aisits_auth_session_checks_total{outcome}` (session lookups of verified access tokens: `active`,
  `ended` — tokens refused because their session ended —, `error` — accepted unchecked while the
  database failed), `aisits_audit_failures_total` (only
  `auth.login.failed` can fail this way now) and the kit's outbox metrics
  `aisits_outbox_relayed_total{type,outcome}`, `aisits_outbox_pending`,
  `aisits_outbox_oldest_pending_seconds`, `aisits_outbox_retrying_rows`,
  `aisits_outbox_failed_rows`.
- **Key rotation**: `POST /api/v2/auth/keys/rotate` as a super admin; other services pick up the
  new key on their next JWKS refresh or at the first unknown `kid`; the old key leaves the JWKS
  ~16 minutes later.
- **Troubleshooting**
  - _Rotating `KEY_ENCRYPTION_SECRET`_ (suspected leak, scheduled rotation): (1) deploy every
    replica with the new secret as `KEY_ENCRYPTION_SECRET` and the old one as
    `KEY_ENCRYPTION_SECRET_PREVIOUS` — both open, the new one seals; (2) run
    `pnpm rotate:key-secret` (one transaction with the rows locked; idempotent; refuses and changes
    nothing when a value opens with neither secret); (3) remove `KEY_ENCRYPTION_SECRET_PREVIOUS` and
    redeploy. After a leak, also rotate the signing key (`POST /auth/keys/rotate`).
  - _Boot fails with `SecretDecryptionError`_: `KEY_ENCRYPTION_SECRET` differs from the one that
    sealed the stored keys. Restore it (or set the old one as `KEY_ENCRYPTION_SECRET_PREVIOUS` and
    rotate); if it is lost, retire the keys
    (`UPDATE auth.signing_keys SET status = 'retired', retired_at = now() WHERE status <> 'retired'`)
    so a new key is generated at boot (issued access tokens become invalid, users refresh), and
    reset MFA of affected users (`mfa_enabled = false, mfa_secret_enc = NULL`).
  - _`pnpm seed:demo` exits with "Refusing to seed demo accounts"_: `NODE_ENV=production`. Demo
    accounts include a super admin; set `SEED_DEMO_ALLOW_PRODUCTION=true` and a
    `SEED_DEMO_PASSWORD` of your own only for a deliberate demo installation.
  - _Sessions show no IP / per-IP throttles share one bucket_: the forwarded client address was not
    an IP (`X-Forwarded-For: foo`, an appended port is stripped) — fix the proxy, and set
    `TRUSTED_PROXIES` to the gateway only.
  - _A failed query logs `SanitizedDatabaseError: <driver message>` with `code` and `query`_:
    the kit's sanitized form, deliberately without the bound values (password hashes, e-mail
    addresses) or the driver's `DETAIL`; the SQLSTATE names the cause (`57014` statement timeout,
    `40P01` deadlock, `23514` check violation, …) and `query` shows the SQL with `$n` placeholders.
  - _Boot logs a warning about `TRUSTED_PROXIES` in production_: the default (loopback and
    private networks) is in effect; set it to the gateway's address or CIDR.
  - _A device fails after an API key rotation_: it still sends the replaced secret after the grace
    period (`previousKeyExpiresAt` in `GET /api-keys`; other services may accept it for 60 s
    more from their cache). `aisits_auth_api_key_introspections_total{outcome="active_previous"}`
    counts introspections that still use a replaced secret during its grace period.
  - _Boot fails with `BootstrapConfigurationError`_: an empty production database needs a
    `BOOTSTRAP_ADMIN_PASSWORD` of its own that satisfies the password policy.
  - _`429 RATE_LIMITED` on login_: wait for `Retry-After`; an operator can clear a window with
    `DEL auth:ratelimit:login-email:<key>` / `auth:ratelimit:login-ip:<ip>`. Behind a proxy, set
    `TRUSTED_PROXIES` or every user shares the proxy's IP budget.
  - _`429 RATE_LIMITED` when inviting or resending an invitation_: the address got 4 invitation
    e-mails of this organization within the hour (`POST …/members` and `…/resend` share the
    budget); the last link keeps working. Wait for `Retry-After`, or clear the window with
    `DEL auth:ratelimit:invitation-email:<orgId>:<key>` (`<key>`: the first 32 hex digits of the
    SHA-256 of the lowercased address).
  - _Refresh answers `403 ORIGIN_NOT_ALLOWED`_: add the web origin to `CORS_ORIGINS`.
  - _Cookie not stored in development_: `COOKIE_SECURE=true` over plain HTTP; set it to `false`.
  - _No reset/invite e-mails_: check `aisits_auth_emails_requested_total{outcome="failed"}` and
    the `notification-email` consumer of the notification service (the `NOTIFY` stream keeps
    requests 7 days). E-mail requests are published after the write commits and not retried (no
    outbox, on purpose: they carry the raw link token, which the database never stores): a user
    repeats forgot-password, an admin resends the invitation (`invitationSent: false` in the answer
    and in the audit record tells them to).
  - _This service's audit records arrive late_: they wait in `auth.outbox` while NATS is
    unreachable (`aisits_outbox_pending`, `aisits_outbox_oldest_pending_seconds` grow) and are
    published when it returns, by any replica. A row that can never be published is parked
    (`aisits_outbox_failed_rows`;
    `SELECT id, data->>'action', last_error FROM auth.outbox WHERE failed_at IS NOT NULL`).
  - _Audit records missing_: check the consumer lag of `auth-audit` and `dlq.AUDIT.auth-audit`
    in the `DLQ` stream. Records the database can never store (header
    `Ais-Its-Dlq-Error-Name: DeadLetterError`, `Ais-Its-Dlq-Error: Audit record <id> (<action>)
can never be stored: … (SQLSTATE …)`, delivery count 1) arrive there at once; records that
    failed `maxDeliver` times on transient errors carry the last error and can be republished once
    the cause is fixed.
- **Upgrading from 0.2.1** (rolling updates are fine): migration `0006` only adds nullable columns
  and `CHECK`s to `sessions`, so 0.2.1 replicas keep working on the upgraded schema — but they do
  not know views: they answer `POST /auth/view-as` and `/auth/view-as/exit` with `404`, return
  `/me` without `viewAs`, and a refresh or switch-org they serve for a view's session issues the
  super admin's own token (switch-org also moves the view's organization). Nobody gains anything a
  super admin does not hold, but the preview is unreliable until every replica runs 0.2.2: finish
  the rollout before the web app offers view-as.
- **Upgrading from 0.2.0** (rolling updates are fine; no migration): 0.2.1 sends the names of its
  records in `audit.recorded.v1` `labels` (contracts 0.4.1) instead of `meta.auditLabels`, and
  still reads `meta.auditLabels` from 0.2.0 records left in the outbox or the stream. While both
  versions run, a 0.2.0 consumer replica ignores `labels` (it strips unknown members) and stores
  such a record with the names as they are when it arrives; a 0.2.0 replica also accepts the access
  tokens of ended sessions until they expire.
- **Upgrading from 0.1.0** (rolling updates are fine): migrations `0003` and `0004` only add
  nullable columns and a `CHECK`, and `0005` creates the `outbox` table, so 0.1.0 replicas keep
  working on the upgraded schema (they ignore the outbox and publish their own records best effort;
  0.2.0 replicas relay the queued ones). While both versions run, a 0.1.0 replica stores audit
  records without names (the API then shows the current names; records of 0.2.0 replicas keep
  their captured names there), does not enforce `expiresAt` or
  the grace period of a rotation (a rotated key's replaced
  secret stops working at once there; an expired key still passes), and answers the new routes
  (`/audit-logs/actions`, `/audit-logs.csv`, `/organizations/stats`, `…/invitations/:id/resend`,
  `/api-keys/:id/rotate`) with `404`, and malformed path ids with a bare `400`. Finish the rollout
  before giving keys an expiry or rotating them, and before the web app uses the new routes.

## Spec notes and deviations

- **Ended sessions end their access tokens here (0.2.1)** — spec §8.2 verifies access tokens
  statelessly, so a token outlived its session for the rest of its `ACCESS_TOKEN_TTL` (15 min):
  after logout, `DELETE /auth/sessions/:id`, refresh token reuse (the family revoked because a token
  was stolen), a disabled account, a removed member or a deleted organization. This service now
  checks the token's session (`sid`) against its `sessions` table on its own routes (a global
  interceptor after the kit's guard) and in `GET /auth/verify` (the gateway's `forwardAuth` for
  `/tiles` and `/api/v1`): the token of an ended session answers `401 UNAUTHORIZED`
  (`WWW-Authenticate: Bearer error="invalid_token"`). Sessions found active are remembered for 5 s
  per replica (a map pan's tile burst costs one lookup), so an ending reaches another replica within
  that time; the replica that ends a session by logout, `DELETE /auth/sessions/:id` or reuse
  detection forgets it at once. A database failure keeps the stateless answer (logged, counted in
  `auth_session_checks_total{outcome="error"}`). **The other services still verify statelessly:**
  there the token of an ended session keeps working until it expires (at most `ACCESS_TOKEN_TTL`),
  and only the refresh fails. An opt-in check in the kit (or a shared revocation list) would close
  that window platform-wide; spec §8.3 should name it.
- **View-as (0.2.2)** — spec §8 has no way for a super admin to see the platform as another role;
  this service adds it without changing the contracts (no release of
  `@darmawanweb/ais-its-contracts`): a view's access tokens use the §8.2 claims unchanged — exactly
  the viewed role in `roles`, the viewed organization in `org`, the super admin in `sub` — so every
  service enforces the role with the kit as it is. The one extra claim, `act: { sub }` (RFC 8693
  §4.1, the actor), is informational: `AccessTokenClaimsSchema` is a non-strict `z.object` that
  strips members it does not know (every contracts version since 0.1.0), so the kit's verifier
  in every service and the web app's token parser accept the token and drop it; nothing grants or
  refuses on it. The view itself is state of the session (`sessions.view_as_*`, migration `0006`),
  reported by `GET /me` (`viewAs`). The organization left for the view
  (`view_as_return_org_id`) has no foreign key on purpose: an organization's deletion locks the
  organization and then its sessions, an exit its session first, and a foreign key action on that
  column could deadlock the two; the exit checks that the organization still exists. The role is
  checked against the organization's kind when the view starts (under a share lock of the
  organization, so a concurrent kind change waits): a later kind change does not end an
  `authority` view (it grants nothing the super admin lacks). Spec §8.4 should name view-as and
  the `act` claim if other services ever need to tell a view's token apart (e.g. to refuse writes
  in a preview), which needs a contracts release.
- **Who grants `ais:ingest`** — spec §8.1/§8.4 list the scope but do not say who may grant it.
  The ingestor accepts any key holding it, whatever the key's organization, and the AIS feed is
  shared by every tenant (§8.5), so this service reserves it to super admins
  (`403 SCOPE_NOT_GRANTABLE`); the spec should state the rule.
- **Invitations** — spec §13.1 lists no invitations table and lets `POST …/members` attach
  existing accounts. To keep tenants from attaching (and probing) each other's accounts, the
  service adds `membership_invitations` (migration `0002`), `GET` and `DELETE
/organizations/:id/invitations[/:invitationId]`, and answers `POST …/members` with the
  invitation. Invitation links are accepted with `POST /auth/password/reset` as the spec says, so
  an existing account accepting an invitation chooses its password again (and its other
  sessions end) — the same proof of mailbox control as a reset. `password_reset_tokens.purpose`
  keeps `invite` in its `CHECK` (spec), but only `reset` tokens are issued.
- **Extra variables** — `KEY_ENCRYPTION_SECRET_PREVIOUS` (rotation of the master secret, with
  `pnpm rotate:key-secret`) and `SEED_DEMO_ALLOW_PRODUCTION` (production guard of the seed) are not
  in spec §13.1.
- **Seed audit** — `pnpm seed:demo` writes its audit records straight into `audit_logs` (the
  table this service owns) instead of publishing them through `AUDIT`: the CLI runs without NATS
  and the records commit with the seeded data.
- **Audit log additions (0.2.0)** — `audit_logs` stores four columns beyond the `audit.recorded.v1`
  fields (`actor_name`, `actor_email`, `org_name`, `target_label`), filled by the consumer from the
  record's `labels` (contracts 0.4.1, trusted as described under _Operations_) and from this
  service's tables when a record arrives; producers that do not send `labels` yet are named through
  their `meta.targetLabel` (or `meta.name`). New read
  routes beyond §13.1: `GET /audit-logs/actions`, `GET /audit-logs.csv`, the `actorEmail` and
  `actionPrefix` filters.
- **Audit outbox (0.2.0)** — the kit's `outbox` table (migration `0005`) is not in the §13.1 table
  list. Spec §7.3 has every service publish `audit.recorded.v1`; this service still does, but
  through the transactional outbox (its records commit with the change they describe), and only
  `auth.login.failed` stays best effort.
- **API key additions (0.2.0)** — `api_keys` gains `expires_at`, `rotated_at`,
  `previous_key_hash` and `previous_key_expires_at` (not in §13.1), `POST /api-keys` accepts
  `expiresAt`, and `POST /api-keys/:id/rotate` replaces the secret in place.
- **Other additions (0.2.0)** — `GET /organizations/stats`, `memberCount` / `apiKeyCount` on the
  organization list, `POST /organizations/:id/invitations/:invitationId/resend`,
  `InvitationDto.invitedByName`, and `ids` / `orgId` filters of `GET /users`.
- **Requests of the web app not implemented** —
  - `requestCount24h` on API keys: the auth service does not see requests. Services introspect a
    key only on a cache miss (the kit caches an active key for 60 s per consuming replica), so
    auth sees at most about one introspection per key, minute and replica; counting those would
    report a number unrelated to traffic. A real count needs the consuming services to report
    usage (a new event or metric in the contracts). `lastUsedAt` (minute resolution) stays.
  - `GET /users?ids=` for `audit:read` holders: the audit records now carry the names of their
    actor, organization and target (captured when written or stored, scoped by the record's tenancy), which
    is what the audit page needed. Opening the platform directory to org admins, even "limited to
    actors in their scope", would let them look up accounts of other tenants (e.g. a super admin
    or a former member) beyond what their own records show. The `ids` batch lookup is available
    to super admins.

## Legacy parity notes

The MVP (`ais-its-mvp-api`, `legacy/be` of the central repository) had no working authentication: its routes did not wire
an auth controller; only `src/validation/auth.validation.ts` (register/login rules) and
`src/utils/jwt.ts` (HS256 access/refresh JWTs from `JWT_SECRET` / `REFRESH_TOKEN_SECRET`) and the
Postman collection `2. Auth` (`register`, `login`, `logout {userId}`) exist. v2 replaces it
entirely (spec §15.6 "authentication everywhere"):

| Legacy                                                       | v2                                                                                                                |
| ------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------- |
| self-registration `POST /auth/register`                      | invitation by an org admin (`POST /organizations/:id/members`); bootstrap/seed for the first accounts             |
| password ≥ 6, ASCII letters and digits (`express-validator`) | ≥ 10 characters with a letter and a digit, any script, ≤ 128 (spec §13.1)                                         |
| bcryptjs dependency                                          | argon2id (m = 19 456 KiB, t = 2, p = 1)                                                                           |
| HS256 JWTs with shared secrets, refresh token as a JWT       | EdDSA access tokens with a public JWKS; opaque rotating refresh tokens with reuse detection in an HttpOnly cookie |
| `logout { userId }` (any caller)                             | `POST /auth/logout` revokes the session of the presented cookie                                                   |
| no roles or tenants                                          | organizations, memberships, roles and permissions of spec §8.4, tenancy of §8.5                                   |

## Methodology & references

The auth service implements the **13 `security` methods** of the methodology catalog
([`docs/references/methods.json`](../../docs/references/methods.json), described in
[`docs/METHODOLOGY.md` §21](../../docs/METHODOLOGY.md#security.password_hashing)), listed by
`GET /api/v2/auth/methodology` ([`implemented-methods.ts`](src/modules/methodology/implemented-methods.ts)):
twelve implemented here, each tagged `@method <id>` in the TSDoc of its implementing symbol
(`pnpm references:verify` in the contracts repository checks the tags against the catalog), and
`security.api_key_hashing`, the SHA-256 of API keys that the contracts package implements
(`hashApiKey`) and auth applies when it issues and rotates keys. The TSDoc of each symbol also
cites its standards (`@see`).

| Method                                                                                       | Rule (file, symbol)                                                                                                | Value                                                             | Sources                                                                                                                                                                                                   |
| -------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`security.password_hashing`](../../docs/METHODOLOGY.md#security.password_hashing)           | Password hashing ([`password-hashing.ts`](src/domain/password-hashing.ts) `ARGON2_PARAMETERS`)                     | argon2id m = 19 456 KiB, t = 2, p = 1, 16-byte salt, 32-byte hash | [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#argon2id), [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106)                       |
| [`security.password_policy`](../../docs/METHODOLOGY.md#security.password_policy)             | Password policy ([`password-policy.ts`](src/domain/password-policy.ts) `checkPasswordPolicy`)                      | ≥ 10 code points, a letter and a digit, ≤ 128                     | spec §13.1, [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html)                                                                                                                             |
| [`security.login_throttle`](../../docs/METHODOLOGY.md#security.login_throttle)               | Login throttling ([`auth-throttle.service.ts`](src/modules/throttling/auth-throttle.service.ts) `THROTTLE_LIMITS`) | 5 / 15 min per e-mail, 20 / 15 min per IP                         | spec §13.1, [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#protect-against-automated-attacks)                                          |
| [`security.refresh_rotation`](../../docs/METHODOLOGY.md#security.refresh_rotation)           | Refresh rotation and reuse detection ([`refresh-rotation.ts`](src/domain/refresh-rotation.ts) `decideRefresh`)     | revoke the family on reuse                                        | spec §8.3, [RFC 9700 §4.14.2](https://datatracker.ietf.org/doc/html/rfc9700#section-4.14.2)                                                                                                               |
| [`security.secret_encryption`](../../docs/METHODOLOGY.md#security.secret_encryption)         | Secret encryption ([`secret-box.ts`](src/domain/secret-box.ts) `sealSecret`)                                       | AES-256-GCM, 96-bit IV, HKDF-SHA256 per purpose                   | [NIST SP 800-38D](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf), [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)                                                      |
| [`security.signing_key_lifecycle`](../../docs/METHODOLOGY.md#security.signing_key_lifecycle) | Signing keys ([`signing-key-rules.ts`](src/domain/signing-key-rules.ts) `retirementGraceSeconds`)                  | Ed25519, kid = JWK thumbprint, grace = TTL + 60 s                 | spec §8.2, [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037), [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638), [RFC 7517 §5](https://www.rfc-editor.org/rfc/rfc7517#section-5)                        |
| [`security.totp`](../../docs/METHODOLOGY.md#security.totp)                                   | TOTP ([`totp.ts`](src/domain/totp.ts) `verifyTotp`)                                                                | SHA-1, 6 digits, 30 s, ±1 step, 160-bit secret                    | [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238), [RFC 4226 §4](https://www.rfc-editor.org/rfc/rfc4226#section-4), [Key URI format](https://github.com/google/google-authenticator/wiki/Key-Uri-Format) |
| [`security.api_key_scope_grant`](../../docs/METHODOLOGY.md#security.api_key_scope_grant)     | API key scopes ([`access-rules.ts`](src/domain/access-rules.ts) `grantableScopes`)                                 | `ais:ingest` for super admins only                                | spec §8.1, §8.5                                                                                                                                                                                           |
| [`security.invitation_consent`](../../docs/METHODOLOGY.md#security.invitation_consent)       | Invitation consent ([`members.service.ts`](src/modules/organizations/members.service.ts) `MembersService.invite`)  | memberships only by accepted invitation                           | spec §8.4                                                                                                                                                                                                 |
| [`security.client_ip`](../../docs/METHODOLOGY.md#security.client_ip)                         | Client address ([`principals.ts`](src/common/principals.ts) `clientInfo`)                                          | the kit's `clientIp` (IPv4-mapped and zone ids stripped)          | spec §8.5                                                                                                                                                                                                 |
| [`security.api_key_rotation`](../../docs/METHODOLOGY.md#security.api_key_rotation)           | API key rotation ([`api-key-lifecycle.ts`](src/domain/api-key-lifecycle.ts) `rotationGraceEnd`)                    | grace period of a replaced secret                                 | spec §8.1                                                                                                                                                                                                 |
| [`security.csv_injection`](../../docs/METHODOLOGY.md#security.csv_injection)                 | CSV export ([`audit-log-csv.ts`](src/modules/audit-logs/audit-log-csv.ts) `csvCell`)                               | RFC 4180; `'` before cells starting with `= + - @` TAB CR         | [RFC 4180](https://www.rfc-editor.org/rfc/rfc4180), [OWASP CSV Injection](https://owasp.org/www-community/attacks/CSV_Injection)                                                                          |
| [`security.api_key_hashing`](../../docs/METHODOLOGY.md#security.api_key_hashing)             | API key hash (contracts `hashApiKey`, applied in [`api-key-material.ts`](src/domain/api-key-material.ts))          | `sk_<10>_<32>` base62, SHA-256 at rest                            | spec §8.1, [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)                                                                                                                                 |

Not a catalog method, but traceable the same way: the refresh cookie
([`refresh-cookie.ts`](src/domain/refresh-cookie.ts): HttpOnly, Secure, SameSite=Strict,
Path=/api/v2/auth) and the Origin check ([`origin-policy.ts`](src/domain/origin-policy.ts)), after
spec §8.3, [RFC 6265bis](https://httpwg.org/http-extensions/draft-ietf-httpbis-rfc6265bis.html)
and the
[OWASP CSRF Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html#verifying-origin-with-standard-headers).

## Contributing

Conventional commits (commitlint), lint-staged on commit (Husky). CI runs format, lint, typecheck,
unit and integration tests, build, the `openapi.json` freshness check and the image build. Release:
move the `Unreleased` entries of [CHANGELOG.md](CHANGELOG.md) under the new version, bump
`package.json`, tag `v<version>`.

## License

Private License ([LICENSE](LICENSE)); `package.json` declares `UNLICENSED`. Use and modification
are restricted to authorized users only.
