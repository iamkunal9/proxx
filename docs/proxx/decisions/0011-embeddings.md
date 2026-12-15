# ADR 0011: Embeddings passthrough, and panel editors for decision and embedding keys

Status: accepted (2026-12-16)

## Context

Clients that do retrieval (RAG, semantic search, memory) need an embeddings endpoint next to chat. proxx
had none, and upstream CLIProxyAPI has none either: its executors and translators are built around chat,
Responses and Messages formats, and its accounts (OAuth subscriptions) mostly cannot embed at all.
Embeddings are sold by API-key providers (DeepInfra, OpenAI, Together, ...) that all speak the de facto
OpenAI format:

- Request: `POST <base>/embeddings` with `{model, input, encoding_format?, dimensions?, user?}`. `input` is a
  string, an array of strings, or token arrays.
- Response: `{object: "list", data: [{object: "embedding", index, embedding}], model, usage: {prompt_tokens,
  total_tokens}}`. With `encoding_format: "base64"` each `embedding` is a base64 string of little-endian
  float32s.

ADR 0008 also left the decision-model keys editable only in the config file. Both features need the same
kind of key editor, so they ship together.

## Decision

### `POST /v1/embeddings`

A native passthrough, built like the decision routes (ADR 0008):

- Registered in `registerProxxDecisionRoutes` (`internal/api/server_routes_decisions_proxx.go`), so it sits
  behind the same `/v1` client-key auth and the device-key model allowlist (ADR 0009). No new upstream hook.
- Code in `internal/proxx/embeddings`. Key rotation and cooldowns moved from `internal/proxx/decisions` to
  a shared `internal/proxx/keypool`, so both use the same rules.
- The body is forwarded unchanged except `model`, which is rewritten from the client alias to the upstream
  model name (one `ojson` `Set`). The upstream status, body (float or base64, untouched) and headers come
  back as is, minus the headers ADR 0008 strips (hop-by-hop, `Content-Length`, `Content-Encoding`,
  `Set-Cookie`, `Vary`, `Access-Control-*`). The client's `Authorization` is replaced by an upstream key;
  no other client headers are forwarded. A gzip or zstd request body is decoded first.
- Errors proxx writes itself use the OpenAI shape `{error: {message, type, param, code}}`.

Config (read per request, so it hot-reloads):

```yaml
proxx:
  embeddings:
    providers:
      - name: deepinfra                               # usage/pricing provider name
        base-url: https://api.deepinfra.com/v1/openai  # POST <base-url>/embeddings
        api-keys: ["..."]
        proxy-url: ""                                  # optional, default: the global proxy-url
        models:
          - name: Qwen/Qwen3-Embedding-8B              # upstream model id
            alias: qwen3-embed-8b                      # what clients send; default = name
```

Routing:

- A request model matches only the providers that list exactly that alias (case-sensitive, like model IDs
  elsewhere). Unknown model: 404 `invalid_request_error` / `model_not_found`.
- Providers are tried in config order. Within a provider, keys start at a round-robin cursor and each key
  is tried at most once per request.
  - 429: the key cools for `Retry-After` (default 60s, capped at 1h), next key.
  - 401/403: the key cools for 10 minutes, next key.
  - 500/502/503/504 or a transport error: next key, no cooldown.
  - Anything else (e.g. 400 for bad input) is returned as is.
- When every key is exhausted, the last upstream answer is returned. When no attempt was possible because
  every key is cooling, proxx answers 429 `rate_limit_error` with `Retry-After` (earliest key). With no keys
  configured for the alias it answers 503.

Usage, cost and request logs work exactly like the decision routes:

- Every upstream attempt publishes a usage record: provider = the provider `name`, `ExecutorType`
  `proxx-embeddings`, model = the upstream model name, alias = the client alias, response model = the
  response `model`. Input tokens come from `usage.prompt_tokens`. Output is always 0.
- Cost uses the normal pricing lookup (ADR 0004): `proxx.pricing.models` (e.g. `model:
  Qwen/Qwen3-Embedding-8B`, `provider: deepinfra`, `input: 0.01`), then the catalog. An unpriced model gets
  no cost (`unknown`), like any other model.
- Attempts are written to request logs as `API REQUEST n` / `API RESPONSE n`, keys masked.

#### Why a separate passthrough, not chat routing

The chat pipeline (translators, executors, scheduler, model registry, model groups) exists to convert
between chat dialects and pick credentials for chat models. Embeddings need none of that: one format, no
streaming, no tools, no thinking. Routing them through it would mean new translator and executor paths in
upstream files (AGENTS.md discourages translator-only changes, and every touched upstream line costs us on
each sync), and the registry would then list the models. A small passthrough with its own key pool keeps
upstream untouched.

#### Why there is never a fallback to another model

An embedding is only comparable with embeddings from the same model (and the same `dimensions`). If a
request for `qwen3-embed-8b` were silently served by `bge-m3` when Qwen is rate-limited, the vectors would
be written into an index built with Qwen, and every later search would quietly return garbage. Nothing
would error. So failover only happens between providers that list the **same alias**, which the operator
asserts are the same model (e.g. the same open-weights model on two hosts). Model groups (ADR 0003) do not
apply to embeddings, and an all-keys-cooling alias returns 429 rather than another model.

#### Why embedding models are not in `/v1/models`

Chat clients populate their model pickers from `/v1/models` and would offer embedding models for chat, which
then fail. The embeddings route does not register anything in the model registry, so the models never
appear there. Clients that embed know their model name from their own config. (Same reason as decision
models in ADR 0008.)

#### Payload rules

User payload rules (`requests.payload.*`) are **not** applied, matching the decision routes (ADR 0008):
the AGENTS.md "payload rules are the final barrier" rule covers executor request building, and this route
builds no executor payload; it forwards the client's body with only `model` rewritten. A test
(`TestPayloadRulesNotApplied`) pins this. If payload rules are ever wanted here, apply them as the last step
after the `model` rewrite.

### Panel editors for decision and embedding keys

Management endpoints under `/v8/management/proxx/` (`internal/api/server_management_proxx_passthrough.go`,
handlers in `internal/api/handlers/management/passthrough_keys_proxx.go`), behind the normal management
auth:

| Route | Body / result |
|---|---|
| `GET /decisions` | `{typesafe, openai}`, each `{base-url, proxy-url, default-base-url, api-keys: [{id, masked}]}` |
| `PUT /decisions` | `{typesafe?, openai?}`, each `{base-url, proxy-url, api-keys: [{id} \| {key}]}`; an omitted vendor is unchanged |
| `GET /embeddings` | `{providers: [{name, base-url, proxy-url, api-keys: [{id, masked}], models: [{name, alias}]}]}` |
| `PUT /embeddings` | `{providers: [...]}` with `api-keys: [{id} \| {key}]`; replaces the whole list |

- Keys are never returned raw. `masked` is the first 4 and last 4 characters (keys of 12 characters or
  fewer are all `*`). `id` is the first 12 hex characters of the key's SHA-256, stable across restarts.
- A write sends the full desired key list: `{id}` keeps a stored key (it may move between embedding
  providers), `{key}` adds a new one, and a stored key that is not listed is removed. An unknown id, or a
  `key` that looks masked (contains `...` or equals a stored key's mask), is a 400, so a masked value is
  never stored.
- Validation (400 with `{error}`): embedding provider `name` required and unique, `base-url` required and
  http(s), model `name` required, alias (resolved, so `alias` defaulting to `name` counts) unique within a
  provider, `proxy-url` must be a URL. Decision `base-url` is optional (vendor default) but must be http(s).
- The answer to a write is the new masked view.
- Saves go through the management config path (comments kept, hot reload). The generic merge only adds and
  updates YAML keys, so a cleared field (emptied key list, removed `base-url` or `alias`) would survive it.
  `config.SaveConfigPreserveCommentsProxxSection` (`internal/config/proxx_yaml.go`) first prunes
  `proxx.<section>` in the file to what the new config renders, then runs the normal save, in one locked
  write.
- The full config API (`/v8/management/config`) still returns these keys in plain text, like every other
  provider key (see ADR 0008).

`selfupdate.APILevel` is 4: panel releases that use these editors declare `proxx-min-backend-api: 4`.

## Alternatives considered

- **Reusing `openai-compatibility` providers for embeddings.** Their keys and base URLs already exist, but
  they are chat providers registered in the model registry; every listed model shows up in `/v1/models`, and
  routing goes through the chat executors. Keeping embeddings separate also keeps the no-cross-model rule
  local and obvious.
- **One alias served by different upstream names.** Allowed: the alias is the contract, and the operator
  maps it to each provider's name for the same model. Proxx cannot verify that two providers really serve
  the same weights; the config comment and this ADR say so.
- **PATCH with add/remove operations for keys.** A full list with `{id}`/`{key}` entries is simpler for the
  panel (it already holds the list) and makes order explicit.
- **Returning raw keys to the panel.** Unnecessary for editing and the panel is often used from a phone.

## Non-goals

- Listing embedding models in `/v1/models`, model groups for embeddings, or any cross-model fallback.
- Translating other embedding formats (Gemini `embedContent`, Cohere, Voyage); add a translator later if a
  consumer needs it.
- Streaming (embeddings have none).

## Tests

- `internal/proxx/embeddings`: string, array and token input; alias → upstream rewrite (byte-identical
  otherwise); base64 passthrough; 429 rotation with `Retry-After`; all keys cooling → 429; 401 cooldown;
  failover to a second provider with the same alias; no fallback to another alias; unknown model 404; no
  keys 503; 400 not retried; usage record; cost from pricing config and unpriced; payload rules not applied.
  Fake upstreams with `httptest`, fake clock.
- `internal/proxx/keypool`: cooldowns per status and `Retry-After` bounds.
- `internal/api/server_routes_embeddings_proxx_test.go`: client key required; models absent from
  `/v1/models`.
- `internal/api/server_management_proxx_passthrough_test.go`: masking, keep/remove/add, clearing fields
  persists, comments survive, validation errors, management auth required.
