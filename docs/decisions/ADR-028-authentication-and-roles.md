# ADR-028: Authentication (local password + passkeys), roles, API tokens, pluggable identity providers

| Field | Value |
|---|---|
| Status | accepted |
| Date | 2026-12-04 |
| Requirements | §33 (amended), §44, §47, §88, §90 |
| Related | ADR-006 in [`01-architecture.md`](../01-architecture.md) (extended), [ADR-026](ADR-026-no-auth-web-hardening-and-listener-safety.md) (CSRF/Host hardening stays), ADR-024 (MCP tool groups) |
| Affects | `internal/contracts` (Principal, Role, AuthMethod, `unauthenticated`), `internal/app/auth` (new), `internal/app/api/authz`, `internal/app/server`, `internal/app/ws`, `internal/app/mcp`, `internal/db/migrations`, `cmd/csd-app`, `installer/install.sh`, `web/`, docs 00/02/04/05/06/14 |

## Context

The v1 requirements (§33) said "no user login"; the product owner has now asked for login. Constraints:

- Local password authentication now; **remote identity sources later** (LDAP, RADIUS, SAML, OIDC) without
  redesign.
- **Passkeys (WebAuthn) now**, usable passwordless and as a second factor.
- Roles now: `admin`, `operator`, `viewer`.
- REST and MCP clients need non-interactive credentials.
- ADR-006 already routes every request through `authz.Middleware` (Principal resolution) and many
  handlers call `authz.Allow(principal, action, resource)`. Not every route calls `Allow`, so route-level
  enforcement must not depend on handlers.
- Pi 3: bounded memory; password hashing must be bounded in cost and concurrency.

WebAuthn constraints that shape deployment: the RP ID **must be a domain name** (an IP address is never
valid), and Chromium disables WebAuthn on pages with TLS certificate errors. A console server reached as
`https://192.0.2.10` with a self-signed certificate therefore cannot use passkeys; it needs a hostname
(DNS or mDNS `*.local`) and a certificate the browser trusts (ACME, an uploaded certificate, or the
self-signed/internal CA certificate installed as trusted on the client). `localhost` works for
development.

## Decision

### 1. Identity model and providers

- Users live in table `users` with `provider` (identity source id, `local` for now) and `external_id`
  (subject at the provider; for `local` equal to the user id). `(provider, external_id)` is unique;
  `username` is unique case-insensitively (stored lower-case).
- Package `internal/app/auth` defines the provider seam:
  ```go
  // ExternalIdentity is what any provider returns after verifying a user.
  type ExternalIdentity struct { Provider, Subject, Username, DisplayName string; Groups []string }
  // PasswordProvider verifies username+password (local now; LDAP, RADIUS later).
  type PasswordProvider interface {
      ID() string; Kind() string; DisplayName() string
      Authenticate(ctx context.Context, username, password string) (*ExternalIdentity, error)
  }
  // RedirectProvider is reserved for SAML/OIDC (not implemented in this ADR).
  type RedirectProvider interface {
      ID() string; Kind() string; DisplayName() string
      Begin(w http.ResponseWriter, r *http.Request) error
      Callback(w http.ResponseWriter, r *http.Request) (*ExternalIdentity, error)
  }
  ```
  Non-local providers will JIT-provision a `users` row and map `Groups` to a role via a configured
  group→role table; that is future work. Only the `local` PasswordProvider is implemented. The public
  route shape `/api/v1/auth/providers/{id}/begin` and `/callback` is reserved and allow-listed as
  unauthenticated, but not registered.
- Passkeys and API tokens attach to the `users` row regardless of provider, so they work unchanged for
  future remote users.

### 2. Local passwords

- argon2id (`golang.org/x/crypto/argon2`), PHC string format
  `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>` (OWASP minimum; ~19 MiB per hash). At most **2
  concurrent** hash operations (semaphore); further logins wait up to 5 s, then get `resource_limit`.
  Stored params are honored on verify and rehashed on login when the defaults change.
- Password policy: 10–256 characters, not equal to the username. No composition rules.
- Unknown users still run a dummy verify (timing equalisation).
- `must_change_password`: a session for such a user may only call `GET /auth/me`, `POST /auth/logout` and
  `POST /auth/me/password`; everything else returns `403 forbidden` with `details.reason =
  "password_change_required"`.

### 3. Brute-force protection (bounded)

- Per username: after 5 consecutive failures, a lockout of 30 s doubling per further failure, capped at
  15 min. Per remote IP: token bucket of 20 attempts / 5 min. Both maps are bounded LRUs (4096 entries);
  when full, the oldest entry is evicted. Locked attempts return `429 resource_limit` with
  `details.retry_after_s`. Failures are audited.
- `disabled` users cannot log in. Disabling a user revokes their sessions and tokens immediately.

### 4. Web sessions

- Opaque 32-byte random token in cookie `csd_session` (`HttpOnly; Secure; SameSite=Strict; Path=/`; no
  `Max-Age`, so it is a browser-session cookie). Only `SHA-256(token)` is stored in `auth_sessions`.
- Idle timeout 8 h, absolute lifetime 7 days (config). `last_seen` is written at most once per minute per
  session.
- At most 32 sessions per user; creating a 33rd evicts the oldest. A login rotates to a new token (no
  session fixation). Logout deletes the row and clears the cookie.
- Sessions are excluded from backups. Users, passkeys and tokens are included (hashes only).
- The session cookie is accepted on `/api/v1/**` and the WebSocket stream. It is **ignored on `/mcp`**,
  which only accepts bearer tokens, because `/mcp` is exempt from the `X-CSD-Client` CSRF header
  (ADR-026). ADR-026's Origin/Host checks and the `X-CSD-Client` header requirement stay in force for all
  cookie-authenticated requests.

### 5. API tokens (REST, MCP, scripts)

- Format `csd_<id>_<secret>`: `id` is 12 lowercase base32 characters, `secret` is 32 random bytes in
  base64url. Stored as `SHA-256(secret)` plus `id`. The token is shown once at creation.
- Sent as `Authorization: Bearer csd_...` on `/api/v1/**`, the stream WebSocket and `/mcp`.
- Each token has a `name`, an optional `expires_at`, and a `role`. The role is ≤ the owner's role at
  creation; at use time the effective role is `min(token.role, user.role)`. `last_used_at` is written at
  most once per minute. At most 50 tokens per user.
- Bearer requests are not subject to the `X-CSD-Client` header requirement (browsers cannot attach
  `Authorization` cross-site without CORS, which is never enabled). Principal `Source` stays as today:
  `MCP` on `/mcp`, `WEB` when `X-CSD-Client: web`, otherwise `REST`.

### 6. Passkeys (WebAuthn)

- Library `github.com/go-webauthn/webauthn` (pure Go). Attestation conveyance `none`; no FIDO MDS
  network fetch. Resident (discoverable) keys `preferred`; user verification `required` for passwordless
  login and `preferred` for the second factor. Algorithms ES256, EdDSA, RS256.
- **RP ID is an explicit setting, never derived from the request `Host`.** Stored in DB `settings` key
  `auth.webauthn` as `{rp_id, rp_display_name, origins[]}`; `origins` defaults to `["https://<rp_id>"]`
  plus `https://<rp_id>:<port>` for each non-443 web listener port. An empty `rp_id` means passkeys are
  **unavailable**: endpoints return `409 conflict` with `details.reason="passkeys_not_configured"`, and the
  UI explains what is needed. Changing `rp_id` invalidates every registered passkey. The API warns about
  this and requires `confirm_invalidate: true`.
- Each user gets a random 64-byte WebAuthn user handle (`users.webauthn_handle`), never the username.
- Ceremony state (challenge, user, purpose, expiry 5 min) is kept in a bounded in-memory map (1024
  entries, oldest evicted) keyed by a random ceremony id returned to the client. It is single use.
- Sign-count regressions are rejected and audited (cloned authenticator), except when both counts are 0.
- At most 20 passkeys per user. Users name their passkeys. Deleting a passkey needs a fresh session (the
  session was created or re-verified within 15 min) to prevent session-hijack persistence.

### 7. Login flows and second-factor policy

- **Password login:** `POST /auth/login {username, password}`. If the user must use a second factor (see
  below), the response is `{"status":"passkey_required","ceremony_id","options"}` and no session is created
  yet; the client completes `POST /auth/login/passkey/finish {ceremony_id, credential}` with a credential
  belonging to that user. Otherwise the response is `{"status":"ok","user":Me}` with the cookie set.
- **Passwordless:** `POST /auth/login/passkey/begin` → `{ceremony_id, options}` (discoverable, empty
  `allowCredentials`, usable with conditional mediation/autofill), then
  `POST /auth/login/passkey/finish {ceremony_id, credential}` → `{"status":"ok","user":Me}`.
- **Second-factor policy** (`settings` key `auth.policy`): `{"require_passkey": "off" | "admins" | "all"}`,
  default `off`. When it applies to a user who has ≥1 passkey, password login requires the passkey step.
  When it applies to a user with **no** passkey, login succeeds but the session is flagged
  `passkey_enrollment_required`: like `must_change_password`, only `/auth/me/**` and logout are allowed
  until a passkey is registered. A forced passkey requirement can never lock out an operator who has
  console/CLI access: `csd-app user reset-passkeys <user>` and `csd-app user passwd <user>` always work.

### 8. Roles and route authorization (fail closed)

Role enforcement happens **centrally in middleware** from one route-policy table in
`internal/app/auth/policy.go`. It does not rely on handlers calling `Allow`:

| Class | Minimum role |
|---|---|
| Public (no auth): `GET /healthz`, `GET /api/v1/health` (body reduced to `{status}` when unauthenticated), `GET /api/v1/auth/providers`, `POST /api/v1/auth/login`, `POST /api/v1/auth/login/passkey/{begin,finish}`, reserved `/api/v1/auth/providers/{id}/{begin,callback}`, static web assets (any non-`/api/`, non-`/mcp` GET) | none |
| Self-service: `/api/v1/auth/me/**`, `POST /api/v1/auth/logout` | any authenticated |
| `GET`/`HEAD` on `/api/v1/**` unless listed below | viewer |
| Read-only POSTs: `search`, `logs/search`, `diff`, `autocomplete`, `cli/complete`, `risk-rules/evaluate`, `redaction-rules/test`, `configs/preview`, `workflows/validate`, `workflows/dry-run` and similar previews, `schedules/preview`, `plugins/inspect` | viewer |
| Other mutations under `/api/v1/**` (sessions, input, locks, TX modes, macros, workflows, runs, captures, files, devices, groups, configs capture/deploy, transfers, bookmarks, approvals decisions, events, triggers, maintenance windows, workspaces) | operator |
| Sensitive reads: `GET secrets/**`, `files/content|download|text`, `diagnostics/**`, `backups/**`, `backup/**`, `auth/users/**`, `auth/sessions`, `auth/settings` | operator for files, admin for the rest |
| Admin: all mutations of `settings/**`, `system/**`, `network/**`, `services/**`, `storage/**`, `backup/**`, `backups/**`, `secrets/**`, `plugins/**`, `transfer/services/**`, `notifications/**`, `risk-rules/**`, `redaction-rules/**`, `health/thresholds`, `inventory/settings`, `updates/**`, `auth/users/**`, `auth/settings` | admin |
| Opening a `shell` (local shell) session | admin |
| **Anything not classified** | **admin** (fail closed) |

A unit test walks every pattern registered on the real API mux and fails if any route falls through to the
default without an explicit entry. Unknown and unclassified routes deny below admin.

Classification choices made in `policy.go` for routes the table above leaves open:
`POST network/tools/*` (ping, DNS, traceroute, TCP test) is operator (diagnostics, not configuration);
mutations of `profiles/**` (SSH/Telnet profiles reference vault secrets) and
`PUT adapters/*/serial-over-ip` (opens a network listener) are admin; `GET pcap/captures/*/download|file`
and `GET pcap/files/*` are operator like file downloads; `GET network/wifi/profiles/export` (carries Wi-Fi
credentials) and `GET`/mutations of `diagnostics-bundles/**` are admin; `GET /csd-ca.pem` is a public
static asset. `require_passkey` has no effect while no RP ID is configured (passkeys unavailable), so it
can never lock users out. A second test (`TestHandlerAuthzMatchesRoutePolicy`) calls every route with a
token of exactly the route's minimum role and fails if the handler-level `Authorizer` denies it.

- **WebSocket stream:** a viewer attachment is forced read-only. `in` frames, mode changes, lock
  operations and BREAK are rejected with `tx_denied`.
- **MCP:** bearer token required. A viewer may call `initialize`/`tools/list`/`ping` and only tools whose
  `ReadOnlyHint` is true. Operator may call all tools except admin-only tool groups (system, network
  config, plugins, secrets management). Local-shell creation is admin.
- **`authz.Authorizer`** (handler-level `Allow`): the new `auth.Authorizer` implements the same role
  rules by action prefix for HTTP principals. It allows in-process principals (`Source` ∈ MACRO,
  WORKFLOW, TRIGGER, SYSTEM, PLUGIN, RFC2217, TCP with empty `UserID`), because those are authorized when
  they are created (the creating user needed operator). HTTP-originated requests never reach
  `PrincipalOf`'s SYSTEM fallback: the middleware always attaches an authenticated principal or answers
  401.
- Workflows/macros/schedules record `created_by` (username) in audit events. Running as the creator's
  identity is future work.

### 9. REST API (`/api/v1/auth`)

All bodies are JSON. `Me` = `{id, username, display_name, role, provider, auth_method, must_change_password,
passkey_enrollment_required, has_password, passkey_count, created_at, last_login_at}`.

| Method & path | Role | Body → Response |
|---|---|---|
| `GET /auth/providers` | public | → `{providers:[{id:"local",kind:"local",display_name:"Local",type:"password"}], passkeys:{available:bool, rp_id, reason?}}` |
| `POST /auth/login` | public | `{username,password,provider?:"local"}` → `{status:"ok",user:Me}` \| `{status:"passkey_required",ceremony_id,options}`; 401 `unauthenticated` on bad credentials (generic message) |
| `POST /auth/login/passkey/begin` | public | `{}` → `{ceremony_id, options}` (`options` = `PublicKeyCredentialRequestOptions` JSON with base64url fields, under `options.publicKey`) |
| `POST /auth/login/passkey/finish` | public | `{ceremony_id, credential}` (`credential` = `PublicKeyCredential.toJSON()` shape) → `{status:"ok",user:Me}` |
| `POST /auth/logout` | auth | → 204, cookie cleared |
| `GET /auth/me` | auth | → `Me` |
| `POST /auth/me/password` | auth | `{current_password,new_password}` → 204. Revokes the user's other sessions. |
| `POST /auth/me/reverify` | auth | `{password}` or a passkey assertion via `.../passkeys/reverify/{begin,finish}` → 204. Refreshes the "fresh" timestamp. |
| `GET /auth/me/passkeys` | auth | → `{items:[{id,name,created_at,last_used_at,backup_eligible,backup_state,transports[],aaguid}]}` |
| `POST /auth/me/passkeys/begin` | auth | `{name}` → `{ceremony_id, options}` (`options.publicKey` creation options) |
| `POST /auth/me/passkeys/finish` | auth | `{ceremony_id, credential}` → passkey item |
| `PATCH /auth/me/passkeys/{id}` | auth | `{name}` → item |
| `DELETE /auth/me/passkeys/{id}` | auth + fresh | → 204 |
| `GET /auth/me/tokens` | auth | → `{items:[{id,name,role,created_at,expires_at,last_used_at}]}` |
| `POST /auth/me/tokens` | auth | `{name, role?, expires_in_days?}` → item + `token` (shown once) |
| `DELETE /auth/me/tokens/{id}` | auth | → 204 |
| `GET /auth/me/sessions` | auth | → `{items:[{id,created_at,last_seen_at,remote,user_agent,auth_method,current}]}` |
| `DELETE /auth/me/sessions/{id}` | auth | → 204 |
| `GET /auth/users` | admin | → `{items:[User]}` where `User` = Me minus session fields plus `disabled, token_count` |
| `POST /auth/users` | admin | `{username, display_name?, role, password?}` → `{user, initial_password?}`. If `password` is omitted, a random one is generated and returned once; `must_change_password=true`. |
| `GET /auth/users/{id}` | admin | → User |
| `PATCH /auth/users/{id}` | admin | `{display_name?, role?, disabled?}` → User. The last enabled admin cannot be demoted, disabled or deleted (`409 conflict`). |
| `DELETE /auth/users/{id}` | admin | → 204 (cascades passkeys, tokens, sessions) |
| `POST /auth/users/{id}/password` | admin | `{password?}` → `{initial_password?}`; sets `must_change_password`, revokes sessions |
| `GET /auth/users/{id}/passkeys` / `DELETE /auth/users/{id}/passkeys/{pid}` | admin | list / remove |
| `GET /auth/settings` | admin | → `{webauthn:{rp_id,rp_display_name,origins[]}, policy:{require_passkey}, session:{idle_timeout,max_lifetime}}` |
| `PUT /auth/settings` | admin | same shape (session read-only, from config) + `confirm_invalidate?` → same |

Errors use the standard envelope. `401 unauthenticated` for a missing, expired or invalid session or
token (responses also carry `WWW-Authenticate: Bearer realm="csd"` when an `Authorization` header was
sent). `403 forbidden` with `details.required_role` for a role denial.

Wire details (normative; the web UI depends on them):

1. A wrong current password on `POST /auth/me/password` and a wrong password on `POST /auth/me/reverify`
   return `401 unauthenticated`. They never revoke the session.
2. Deleting a passkey without a fresh session returns `403 forbidden`, `details.reason =
   "fresh_session_required"`.
3. The restriction gate returns `403 forbidden` with `details.reason` `"password_change_required"` or
   `"passkey_enrollment_required"`. A successful password change clears `must_change_password`, and the
   first passkey registration clears `passkey_enrollment_required`; both apply to the current session at
   once, with no new login. While enrollment is required, `POST /auth/me/tokens` is also refused (a token
   would bypass the requirement).
4. Every WebAuthn `options` value is wrapped as `{"publicKey": {...}}` with unpadded base64url binary
   fields (`user.id`, `challenge`, `allowCredentials[].id`, `excludeCredentials[].id`). `credential` is
   `{id, rawId, type, authenticatorAttachment?, clientExtensionResults, response}` with base64url values;
   `response` is `{clientDataJSON, attestationObject, transports[]}` (registration) or
   `{clientDataJSON, authenticatorData, signature, userHandle?}` (assertion).
5. `GET /auth/settings`: `session.idle_timeout` and `session.max_lifetime` are Go duration strings
   (`"8h0m0s"`).
6. `PUT /auth/settings` changing `rp_id` while passkeys exist, without `confirm_invalidate: true`, returns
   `409 conflict` with `details.reason = "confirm_invalidate_required"` and `details.passkey_count`.
   With confirmation every passkey is removed. Origins echoed back unchanged from `GET` are treated as the
   derived defaults. Passkey endpoints answer `409` with `details.reason = "passkeys_not_configured"`
   while no RP ID is set.
7. `POST /auth/users/{id}/password` accepts `{}` (or an empty body) and generates a password.
8. `GET /auth/providers` carries `auth_disabled: true` when `app.auth.disabled` is set; `GET /auth/me`
   then answers a synthetic admin `Me` with `auth_method: "disabled"`, and the other `/auth/me/**`
   endpoints answer `409` with `details.reason = "auth_disabled"`.
9. Other `details.reason` values: `last_admin` (409, last enabled admin), `ceremony_expired` (400,
   unknown/expired/used ceremony id), `username_taken` (409). Rate limits answer `429 resource_limit` with
   `details.retry_after_s`.
10. MCP sessions are bound to the token's user; another user's token cannot use an `Mcp-Session-Id`.
    Viewers may also call `resources/list|templates/list|read` (read-only).

### 10. Configuration (`app.auth` in config.yaml)

```yaml
app:
  auth:
    session_idle_timeout: 8h
    session_max_lifetime: 168h
    # Emergency switch for lab use only; logs a loud warning at every start and sets a banner in the UI.
    # disabled: false
```
Passkey and policy settings live in the DB (`settings`) so an admin can change them in the UI.

### 11. Bootstrap and recovery

- `csd-app user <subcommand>` works directly on the database (run as the `csd` user; services may be
  running): `list`, `add <name> --role R [--password-stdin]`, `passwd <name> [--password-stdin]`,
  `set-role <name> R`, `disable|enable <name>`, `delete <name>`, `reset-passkeys <name>`,
  `revoke-sessions <name>`, and `bootstrap`.
- `csd-app user bootstrap`: if no enabled admin exists, create (or re-enable) `admin` with a random
  20-character password and `must_change_password=true`. Print it once to stdout. Otherwise print nothing
  and exit 0. The installer runs it on fresh install **and on upgrade**, so a running pre-auth system is
  never left without a usable admin, and shows the password in its final summary.
- Existing REST/MCP clients receive `401` after the upgrade until they are configured with an API token.

### 12. Audit

Events (category `auth`, through the existing event store): `auth.login` (method, provider, remote),
`auth.login_failed` (username, reason, remote; never the password), `auth.logout`, `auth.locked_out`,
`auth.password_changed`, `auth.passkey_added`/`removed`, `auth.passkey_counter_regression`,
`auth.token_created`/`revoked`, `auth.user_created`/`updated`/`deleted`, `auth.settings_changed`.

## Consequences

- ADR-006's "auth by changing only the resolver" holds for identity. Roles needed a central route-policy
  table because handler `Allow` coverage was incomplete.
- Passkeys need a hostname and a trusted certificate. IP-only deployments keep password login (with the
  UI explaining the passkey prerequisites).
- REST/MCP clients must be reconfigured with tokens after upgrade.
- Future providers (LDAP, RADIUS, SAML, OIDC) plug in via `PasswordProvider`/`RedirectProvider` plus a
  group→role mapping; no schema change is expected beyond provider config.
