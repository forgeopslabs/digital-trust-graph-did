# API Endpoints

## Resolver Service (`:8081`)

- `GET /healthz`
- `GET /readyz`
- `POST /v1/dids`
- `GET /v1/dids/{did}`
- `GET /v1/dids/{did}?atBlock={n}` (runtime backend only)
- `PATCH /v1/dids/{did}`
- `GET /v1/dids/{did}/history`
- `GET /v1/dids/{did}/history?atBlock={n}` (runtime backend only)
- `POST /v1/dids/{did}/rotate-key`
- `POST /v1/dids/{did}/deactivate`
- `POST /v1/dids/{did}/recover`

Resolver backend mode:
- `RESOLVER_BACKEND=inmemory` (default)
- `RESOLVER_BACKEND=runtime` (uses `did-runtime` dispatch and block snapshots)

## OIDC Bridge Service (`:8082`)

- `GET /healthz`
- `GET /readyz`
- `GET /.well-known/openid-configuration`
- `GET /jwks.json`
- `GET /authorize`
- `POST /token`
- `POST /did/challenge`
- `POST /did/verify`

`GET /authorize` query fields:
- `response_type` (must be `code`)
- `client_id`
- `redirect_uri`
- `state` (optional)
- `scope` (optional)
- `nonce` (optional)
- `did` (required when initiating DID-auth bootstrap)
- `domain` (required when initiating DID-auth bootstrap)
- `code` (optional; when present, endpoint returns redirect response)

Wire-format notes:
- `/authorize` accepts query parameters only (HTTP `GET`); do not send JSON request body.
- `/authorize` field names are snake_case (`client_id`, `redirect_uri`).
- `/did/challenge`, `/did/verify`, and `/token` expect JSON with camelCase fields (`clientId`, `redirectUri`, etc.).

`POST /did/challenge` request fields:
- `did`
- `clientId`
- `domain`
- `audience` (optional; defaults to `clientId`)
- `redirectUri` (optional)
- `state` (optional)
- `scope` (optional)
- `nonce` (optional)

`POST /did/verify` request fields:
- `challengeId`
- `did`
- `signatureBase64`
- `verificationMethodId`

`POST /token` request fields:
- `grantType` (must be `authorization_code`)
- `code`
- `clientId`
- `redirectUri` (required when code was minted with redirect URI binding)

## API Gateway (`:8080`)

- `GET /healthz`
- `GET /readyz`
- `GET /v1/dids/{did}`
- `GET /v1/auth/authorize`
- `POST /v1/auth/challenge`
- `POST /v1/auth/verify`
- `POST /v1/auth/token`
- `POST /v1/vc/issue`
- `POST /v1/vc/verify`
- `POST /v1/vc/revoke`
- `GET /v1/vc/status/{credential_id}`
- `POST /graphql`
- `GET /graphql/playground`

## VC Service (`:8083`)

- `GET /healthz`
- `GET /readyz`
- `POST /v1/vc/issue`
- `POST /v1/vc/verify`
- `POST /v1/vc/revoke`
- `GET /v1/vc/status/{credential_id}`

`POST /v1/vc/issue` request fields:
- `issuerDid`
- `verificationMethodId`
- `issuerSecretKeyMultibase`
- `schemaId`
- `credentialSubject`
- `additionalContext` (optional)
- `credentialId` (optional)
- `expiresInSeconds` (optional)

`POST /v1/vc/verify` request fields:
- `jwt`
- `checkRevocation` (optional; defaults to `true`)

`POST /v1/vc/revoke` request fields:
- `credentialId`
- `issuerDid`
- `verificationMethodId`
- `issuerSecretKeyMultibase`
- `reason` (optional)

## Abuse Control Behavior

Public mutation/auth endpoints are rate-limited via fixed-window controls.

- configuration:
  - `RATE_LIMIT_WINDOW_SECONDS`
  - `RATE_LIMIT_MAX_REQUESTS`
- rejection contract:
  - HTTP `429`
  - `{ "code": "429", "message": "rate limit exceeded for <scope>; retry in <window> seconds" }`
