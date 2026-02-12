# API Endpoints

## Resolver Service (`:8081`)

- `GET /healthz`
- `POST /v1/dids`
- `GET /v1/dids/{did}`
- `PATCH /v1/dids/{did}`
- `GET /v1/dids/{did}/history`
- `POST /v1/dids/{did}/rotate-key`
- `POST /v1/dids/{did}/deactivate`
- `POST /v1/dids/{did}/recover`

## OIDC Bridge Service (`:8082`)

- `GET /healthz`
- `GET /.well-known/openid-configuration`
- `GET /jwks.json`
- `GET /authorize`
- `POST /token`
- `POST /did/challenge`
- `POST /did/verify`

## API Gateway (`:8080`)

- `GET /healthz`
- `GET /v1/dids/{did}`
- `POST /v1/auth/challenge`
- `POST /v1/auth/verify`
- `POST /graphql`
- `GET /graphql/playground`
