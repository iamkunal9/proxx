# 0010: Cloudflare Access login for the management panel

Date: 2026-12-16. Status: accepted, implemented.

## Problem

The panel and every `/v8/management` route take one shared management key. When the panel is already
behind Cloudflare Access with Google login (two people, `proxx.<domain>` through a `cloudflared`
tunnel), typing the shared key again adds friction and still leaves one secret shared by everyone.

The key can't just be switched off for that host. `cloudflared` connects from 127.0.0.1, so proxx sees
tunnel traffic as local and can't tell it apart from any other process on the box. On the production
server that includes an agent that runs shell commands. A keyless "trust localhost" mode would give all
of those processes full management access (provider keys, config writes).

## Decision

Trust the **signed Cloudflare Access token**, not the network path. Cloudflare adds
`Cf-Access-Jwt-Assertion` to every request it forwards. When `proxx.cloudflare-access` is enabled and
that header verifies, the request is authenticated without the management key:

- RS256 only, signature checked against `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`
  (cached 1h; an unknown `kid` refetches at most once a minute).
- `iss` must be the team domain, `aud` must contain a configured AUD tag, `exp`/`nbf` checked with 1
  minute of skew, `type` must be `app` (service tokens carry no email), and the email must be in
  `allowed-emails` when that list is set.
- The remote-management gate is unchanged: Access replaces the key, not `allow-remote`.
- Anything else (no header, bad token, Access disabled) falls through to the upstream key check
  unchanged, so the key, the local password and the env secret all keep working.

A local process can't forge the token (it needs Cloudflare's private key), so the box stays locked.

Rejected:
- Turning the key off, or trusting 127.0.0.1: see the problem above.
- Native Google OIDC in proxx: more code (sessions, callback, CSRF) for what Access already does, and
  Access also keeps the panel off the public internet.
- A static shared header set in the tunnel config: a secret again, and readable by anything that can
  read the tunnel config.

## Design

- Package `internal/proxx/cfaccess`: config check, JWT verification, key cache. No JWT library;
  `crypto/rsa` plus moego `json`/`base64`.
- Hook: `internal/api/handlers/management/handler.go` `Middleware()` calls `h.proxxAuthenticate(...)`
  instead of `h.authenticateManagementKey(...)` (one line). `handler_cfaccess_proxx.go` holds the rest.
- `GET /v8/management/proxx/session` (management auth) → `{"method":"cloudflare-access","email":…}` or
  `{"method":"key"}`.
- The panel probes that route on load without a key and with `X-Proxx-Session-Probe: 1`. That keyless
  probe gets 401 **without** counting as a failed login, so it never trips the 5-failure IP ban (which
  everyone behind the tunnel shares). A probe that carries a key is an ordinary attempt.
- Panel (`proxx-panel`): `loginWithCloudflareAccess` runs after the remembered-key auto login fails or
  is absent; it logs in with an empty key and keeps nothing secret in storage (only a `proxx.cloudflareAccess`
  hint for the splash screen). Logout also ends the Access session (`/cdn-cgi/access/logout`), otherwise
  the next load would sign straight back in.

## Config

```yaml
proxx:
  cloudflare-access:
    enabled: true
    team-domain: myteam            # or myteam.cloudflareaccess.com
    audience: ["<Access app AUD tag>"]
    allowed-emails: []             # optional extra allow list
```

Keep the management key configured: it is still needed off the Access host (SSH tunnel, scripts).
