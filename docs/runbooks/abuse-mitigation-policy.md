# Abuse Mitigation Policy

This policy defines baseline abuse controls for public DID/auth/VC endpoints.

## Goals

- protect identity and auth endpoints from automated request floods.
- preserve service availability under abusive traffic.
- fail safely with deterministic `429` responses and auditable logs.

## Implemented Controls

### Fixed-Window Rate Limiting

- In-memory per-service, per-identity limiter.
- Identity extraction order:
  1. `x-forwarded-for`
  2. `x-real-ip`
  3. `unknown`

Configuration environment variables:

- `RATE_LIMIT_WINDOW_SECONDS` (default `60`)
- `RATE_LIMIT_MAX_REQUESTS` (default `120`)

### OIDC Bridge Protected Scopes

- `GET /authorize`
- `POST /token`
- `POST /did/challenge`
- `POST /did/verify`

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
2. Reduce `RATE_LIMIT_MAX_REQUESTS` temporarily during active abuse.
3. Prefer tightening high-risk scopes before broad global restrictions.
4. Track request IDs and abuse decision logs for forensics.

## Known Limitations

- Rate limits are process-local and reset on restart.
- Multi-instance global consistency is not yet implemented.
- Identity quality depends on trusted proxy header handling.
