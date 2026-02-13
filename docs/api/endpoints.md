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

`POST /did/challenge` request fields:
- `did`
- `clientId`
- `domain`
- `audience` (optional; defaults to `clientId`)

`POST /did/verify` request fields:
- `challengeId`
- `did`
- `signatureBase64`
- `verificationMethodId`

## API Gateway (`:8080`)

- `GET /healthz`
- `GET /readyz`
- `GET /v1/dids/{did}`
- `POST /v1/auth/challenge`
- `POST /v1/auth/verify`
- `POST /graphql`
- `GET /graphql/playground`
