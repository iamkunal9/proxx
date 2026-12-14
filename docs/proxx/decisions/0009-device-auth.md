# 0009: Device-code login with phone approval

Date: 2026-12-15. Status: accepted, implemented.

## Problem

Client keys (`access.api-keys`) are long random strings. On a borrowed or temporary machine you
don't have the key, and typing a long-lived secret on an untrusted machine is risky anyway. Clients
(Claude Code, Codex, SDKs) send a static bearer key on every request, so an interactive login
(TOTP, password, OAuth) can't replace the key itself. It can only mint one.

## Decision

Use an RFC 8628-style device authorization flow that issues short-lived client keys:

1. The new machine runs `eval "$(curl -fsSL https://<host>/proxx/login | sh)"`, or opens
   `/proxx/login` in a browser. It gets a user code (`KXQP-MTVZ`) and a link, then polls.
2. On a trusted device (a phone), the admin opens `/proxx/approve?code=…` and enters the
   management key (the page can remember it in that browser's localStorage). The page shows the
   requesting name, IP and user agent, and the admin picks a lifetime and approves or denies.
3. The machine's next poll returns `sk-proxx-tmp-…` exactly once. The script prints
   `ANTHROPIC_BASE_URL` / `ANTHROPIC_AUTH_TOKEN` / `OPENAI_BASE_URL` / `OPENAI_API_KEY` exports.

No secret is typed on the new machine. What it ends up holding expires on its own and can be revoked.

Rejected:
- TOTP or password alone: the code or password is typed on the untrusted machine. It is also
  weaker against guessing (6 digits) unless rate limited hard.
- Google OAuth: you'd sign in to Google on a machine you don't trust.
- Passkeys: more server work, and a browser is needed on the new machine (no SSH-only use).

## Design

- Package `internal/proxx/deviceauth`: store, access provider, public HTTP handlers, embedded
  pages and script (`assets/`).
- **Access provider** `proxx-device` (`sdk/access` registry), registered only while
  `proxx.device-auth.enabled` is true. It is registered next to upstream's inline key provider at
  both places that provider is registered (builder and `ApplyAccessProviders`), so startup and hot
  reload agree. It only handles keys with the `sk-proxx-tmp-` prefix (else `NotHandled`), so it
  never changes how configured keys are checked.
  - Registered while disabled, it would turn upstream's "no providers = open access" into 401s.
    Enabled with no `access.api-keys`, every request needs a temporary key; that is intended.
  - Principal is the raw key (like configured keys), so usage stats and caller scoping work as
    usual. `Token.usage_key` matches the usage panel's masked key.
- **Store:** pending codes live in memory for 10 minutes. Issued tokens are saved to
  `proxx-device-tokens.json` (0600, atomic write) as SHA-256 hashes, never raw keys. Last-used
  times are kept at one-minute resolution and written on the next save or at shutdown.
  - A key approved but never picked up is deleted when its code expires.
- **Limits:** 20 pending codes in total and 3 per client IP. A poll faster than the 5s interval
  gets `slow_down`. The device code is 32 random bytes, so it can't be guessed. The user code is only
  accepted through management auth.
- **Lifetime:** `default-ttl-hours` (8), capped at `max-ttl-hours` (168).
- **Base URL:** `public-url`, otherwise `X-Forwarded-Proto` + `Host`. It is rejected outside a
  conservative character set because it is embedded in a shell script.
  - proxx's buffered connection exposes an empty `tls.ConnectionState` on plain connections, so
    TLS is detected with `r.TLS.HandshakeComplete`, not `r.TLS != nil`.
- **Pages:** inline script/style allowed only by a per-response CSP nonce, `connect-src 'self'`,
  `frame-ancestors 'none'`, no-referrer. All data is rendered with `textContent`.

## Endpoints

Public (404 while disabled, `Cache-Control: no-store`):
- `GET /proxx/login`: the shell script (curl), or an HTML page for browsers (`Accept: text/html`)
  that runs the same flow and shows the key with shell/PowerShell snippets.
- `GET /proxx/approve`: the approval page (calls the management API below).
- `POST /proxx/device/code` `{name?}` → `{device_code,user_code,verification_uri,
  verification_uri_complete,expires_in,interval}`. Returns 429 when limits are hit.
- `POST /proxx/device/token` `{device_code}` (JSON or form) → 200 `{api_key,token_type,expires_at,
  expires_in,base_url}`, or 400 `{error: authorization_pending|slow_down|access_denied|expired_token}`.

Management (`/v8/management/proxx`, management auth). Approving from a phone needs remote
management enabled (`management.allow-remote`) and a `management.secret-key`.
- `GET /device` → `{enabled,default_ttl_hours,max_ttl_hours,requests:[…],tokens:[…]}`
- `POST /device/approve` `{user_code, ttl_hours?, name?}` → the token (without the raw key).
  Returns 404 for an unknown code, 409 when already decided or disabled.
- `POST /device/deny` `{user_code}`
- `DELETE /device/tokens/:id` (revoke; works while disabled)

## Model scoping (2026-12-15)

A key can be limited to a list of models when it is approved (`models` in `POST /device/approve`)
or later (`PATCH /device/tokens/:id` `{models}`; an empty list means all models).

- Matching: case-insensitive, exact or by prefix with a trailing `*` (`claude-*`); `*` matches all.
  A thinking suffix (`model(high)`) is ignored. A model group (`auto`) counts as one model, so allowing
  a group allows its members. Upstream's own `auto` resolution happens before the check, so only a
  proxx group named `auto` can be allowed by that name.
- Enforcement is at the top of `Manager.Execute` / `ExecuteStream` / `ExecuteCount`, inside the
  existing proxx model-group hooks (`sdk/cliproxy/auth/model_groups_proxx.go`), so no upstream line
  changed. Every protocol that executes through the auth manager is covered, including Responses
  websockets and count-tokens. Group members re-enter `Execute` with a context marked as checked.
  A denied request gets 403 `model_not_allowed`.
- Routes that pick credentials themselves are closed to restricted keys at auth time (403), by an
  allowlist of client routes in `deviceauth/models.go` (`/v1/models`, chat/completions, completions,
  messages, responses, images, audio speech, systemone, decisions, `/backend-api/codex/responses`,
  `/v1beta/models`). Realtime/live, alpha search, muse-code, video and the tunnel are refused.
  Unrestricted keys have no route limit.
- The decision passthrough (`/v1/systemone`, proxx's `/v1/decisions` path) checks the body's model
  itself (`decisions.Vendor.Serve`).
- `GET /v1/models` is filtered for restricted keys (`deviceauth.ModelListFilter`, mounted with the
  decisions gate in `server_routes_decisions_proxx.go`). Claude listings show non-Claude models as
  `claude-fable-5-dd-<reversed>`; the filter decodes those names before matching. Gemini's
  `/v1beta/models` listing is not filtered (requests are still enforced).
- `GET /device` also returns `available_models` (model groups, then registry IDs) for pickers.

## Panel

`iamkunal9/proxx-panel` has a Device login page (`/#/device-login`): enable toggle and login
command, pending requests with approve (lifetime + allowed models) / deny, and active keys with
allowed-model editing and revoke.

## Limitations

- No per-key request rate limits or spend caps; a key has the same throughput as a configured key.
- The phishing risk of device flows remains: approve only codes you just requested. The page shows
  name, IP and client to help.
- Behind a reverse proxy without trusted-proxy config, every client has the proxy's IP. The
  per-IP limit then acts as a global limit of 3 pending codes.
