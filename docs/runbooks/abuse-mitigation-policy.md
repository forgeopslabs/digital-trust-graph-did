# Abuse Mitigation Policy

This policy defines baseline abuse controls for public DID/auth/VC endpoints.

## Goals

- protect identity and auth endpoints from automated request floods.
- preserve service availability under abusive traffic.
- fail safely with deterministic `429` responses and auditable logs.

## Implemented Controls

### Fixed-Window Rate Limiting

- Layered gateway limiter with distributed backend support.
- Key dimensions:
  1. endpoint scope
  2. source IP (`x-forwarded-for` -> `x-real-ip` -> `unknown`)
  3. `client_id` (when available)
  4. `did` (when available)
- Gateway and upstream services both enforce limits; gateway is the internet edge guardrail.
- Identity extraction order:
  1. `x-forwarded-for`
  2. `x-real-ip`
  3. `unknown`

Configuration environment variables:

- gateway abuse control:
  - `ABUSE_LIMIT_BACKEND` (`memory`, `sqlite`, or `redis`)
  - `ABUSE_LIMIT_SQLITE_PATH` (when backend is `sqlite`)
  - `ABUSE_LIMIT_REDIS_URL` (when backend is `redis`)
  - `ABUSE_LIMIT_REDIS_KEY_PREFIX` (default `gateway-abuse`)
  - `ABUSE_LIMIT_REDIS_TIMEOUT_MS` (default `2000`)
  - `ABUSE_LIMIT_REDIS_RETRIES` (default `2`)
  - `ABUSE_BURST_WINDOW_SECONDS` (default `10`)
  - `ABUSE_BURST_MAX_REQUESTS` (default `30`)
  - `ABUSE_SUSTAINED_WINDOW_SECONDS` (default `60`)
  - `ABUSE_SUSTAINED_MAX_REQUESTS` (default `120`)
  - `ABUSE_LOCKDOWN_PROFILE` (`normal`, `strict`, `lockdown`)
  - `ABUSE_LIMIT_CLEANUP_INTERVAL_SECONDS` (default `30`)
- upstream service defaults:
  - `RATE_LIMIT_WINDOW_SECONDS` (default `60`)
  - `RATE_LIMIT_MAX_REQUESTS` (default `120`)
  - OIDC4 high-risk endpoint cap (effective): `min(RATE_LIMIT_MAX_REQUESTS, 60)`

### OIDC Bridge Protected Scopes

- `GET /authorize`
- `POST /token`
- `POST /did/challenge`
- `POST /did/verify`
- `POST /oidc4vp/request-object`
- `POST /oidc4vp/request-object/validate`
- `POST /oidc4vp/response/direct-post`
- `POST /oidc4vp/response/direct-post.jwt`
- `POST /oidc4vci/credential-offers`
- `GET /oidc4vci/credential-offers/{offer_id}`
- `POST /oidc4vci/credentials`

High-risk OIDC4 scopes with tighter cap:

- `oidc4vp_direct_post_response`
- `oidc4vp_direct_post_jwt_response`
- `oidc4vci_credential_issue`

### Resolver Protected Scopes

- `POST /v1/dids`
- `PATCH /v1/dids/{did}`
- `POST /v1/dids/{did}/rotate-key`
- `POST /v1/dids/{did}/deactivate`
- `POST /v1/dids/{did}/recover`

## Response Contract

When blocked, services return:

- HTTP status `429 Too Many Requests`
- error envelope:
  - `code: "429"`
  - `message: "rate limit exceeded for <scope>; retry in <window> seconds"`

## Operational Guidance

1. Start with conservative defaults in production.
2. During active abuse, move profile from `normal` -> `strict` -> `lockdown`.
3. If needed, reduce `ABUSE_BURST_MAX_REQUESTS` and `ABUSE_SUSTAINED_MAX_REQUESTS`.
4. Prefer tightening high-risk scopes before broad global restrictions.
5. Track request IDs and abuse decision logs for forensics.

For OIDC4 incidents, prioritize reducing traffic against high-risk scopes first, then apply global tightening if attack traffic remains distributed.

## Emergency Rollback

1. If distributed backend is unavailable, fail closed is expected (`503`) to avoid bypassing controls.
2. Restore backend availability first; avoid disabling gateway abuse controls during incidents.
3. As a temporary break-glass action, switch `ABUSE_LIMIT_BACKEND=memory` on a single replica and scale horizontally only after restoring shared backend.
4. After incident closure, revert to distributed backend and verify `/readyz` fields:
   - `abuseLimitBackend`
   - `abuseLimitProfile`
   - `abuseCounterCount`

## Known Limitations

- Redis backend is the production default for multi-node deployments.
- SQLite backend is for local/non-prod only unless shared-fs constraints are explicitly accepted.
- Identity quality depends on trusted proxy header handling.
