# Sample RP Wallet App (Dual-Stack)

This runbook covers `apps/sample-rp-wallet`, a local RP/wallet emulator for:

- OIDC4VP verifier flow (`request-object` -> `validate` -> `direct-post`)
- OIDC4VCI issuer flow (`credential-offer` -> `token` -> `credentials`)
- Legacy DID-auth (`challenge` -> `verify` -> `token`) for migration compatibility

## Quickstart (From Zero)

From repository root, start the full local stack + UI:

```bash
scripts/interop/run_oidc4_ui_demo.sh start
```

Open:

```text
http://127.0.0.1:3000
```

Run the guided UI sequence:
1. `A) User DID Login Experience` (realistic RP + wallet approve + callback + token flow)
2. `0) Run Full Demo`
3. `1) Stack Health`
4. `5) Show Config`

Stop when done:

```bash
scripts/interop/run_oidc4_ui_demo.sh stop
```

Inspect status/logs:

```bash
scripts/interop/run_oidc4_ui_demo.sh status
scripts/interop/run_oidc4_ui_demo.sh logs
```

## Prerequisites

1. Start services manually (skip if using `run_oidc4_ui_demo.sh start`):

```bash
RESOLVER_BACKEND=runtime cargo run -p resolver-service
```

```bash
RESOLVER_BASE_URL=http://127.0.0.1:8081 \
OIDC_AUTH_STATE_BACKEND=memory \
cargo run -p oidc-bridge-service
```

```bash
RESOLVER_BASE_URL=http://127.0.0.1:8081 \
OIDC_BASE_URL=http://127.0.0.1:8082 \
VC_BASE_URL=http://127.0.0.1:8083 \
cargo run -p api-gateway
```

2. Generate local Ed25519 key used for DID registration and proof signing:

```bash
mkdir -p .local/keys/alice
openssl genpkey -algorithm Ed25519 -out .local/keys/alice/did_ed25519_private.pem
```

3. Ensure Node.js 20+ and `pnpm` are available.

## Run App

```bash
pnpm --dir apps/sample-rp-wallet start
```

Open:

```text
http://127.0.0.1:3000
```

Optional local helper tests:

```bash
pnpm --dir apps/sample-rp-wallet test
```

## UI Actions

1. `User DID Login Experience`
- Starts DID-auth as a relying-party session (`/api/ux/start-login`).
- Opens wallet approval page (`/wallet/approve`) to simulate user consent/signature.
- Approves challenge and redirects through `/authorize` to RP callback.
- Callback exchanges authorization code for token and renders token/session details.
- Use this to visualize the actual browser flow users will experience.

2. `Run Full Demo`
- Runs stack health validation.
- Ensures DID exists.
- Executes OIDC4VP + OIDC4VCI flow.
- Executes legacy DID-auth flow.
- Returns aggregated validation summary for the full end-to-end path.

3. `Stack Health`
- Checks resolver, OIDC bridge, and API gateway readiness.
- Use this before running individual actions.

4. `Setup DID`
- Resolves `did` from resolver.
- If missing, creates DID with verification method `<did>#key-1` using local public key.
- Expected result: `status` is `created` or `exists`.

5. `OIDC4VP + OIDC4VCI`
- Fetches OIDC4VP metadata (`/v1/auth/oidc4vp/metadata`).
- Creates and validates request-object with `responseUri` binding (final mode).
- Submits OIDC4VP `direct_post` using `application/x-www-form-urlencoded` transport (final mode).
- Fetches OIDC4VCI metadata (`/v1/auth/oidc4vci/metadata`).
- Creates credential offer and retrieves offer document.
- Exchanges pre-authorized code at `/v1/auth/token`.
- Signs OIDC4VCI proof JWT with local Ed25519 key and calls `/v1/auth/oidc4vci/credentials`.
- If issuance is deferred (`deferred = true`), completes issuance via `/v1/auth/oidc4vci/deferred-credentials`
  using `POST` body `{ "transactionId": "<value>" }` and bearer access token.
- Extracts credential `jti` and queries resolver anchor `/v1/anchors/{jti}`.

Expected output artifacts:
- `requestObject.requestObjectId`
- `requestObjectValidation.valid = true`
- `directPost.accepted = true`
- `credentialOffer.offerId`
- `token.accessToken` and `token.cNonce`
- `credentialIssueInitial` (initial `/credentials` response)
- `credentialIssue` (final credential response after optional deferred completion)
- `credentialIssue.credential` or `credentialIssue.credentials[0].credential` (compact JWT)
- `credentialId` (from JWT `jti`)
- `anchorLookup.found = true` in healthy flow

6. `Legacy DID-auth`
- Executes existing `/authorize` + `/challenge` + `/verify` + `/token` flow with PKCE `S256` (`code_challenge`/`code_verifier`) for strict RP compatibility.
- Use this during migration when RP clients still rely on legacy DID-auth.

OIDC4VP compatibility mode:
- Set `OIDC4VP_MODE=compat` if you must validate legacy JSON direct-post payload behavior.
- In compatibility mode, the app submits both `responseUri` and `redirectUri`, and uses JSON transport for `/oidc4vp/response/direct-post`.

7. `Show Config`
- Displays all resolved runtime configuration values in the UI, including gateway/resolver URLs and signing key path.

## Environment Variables

- `SAMPLE_APP_HOST` (default `127.0.0.1`)
- `SAMPLE_APP_PORT` (default `3000`)
- `GATEWAY_BASE_URL` (default `http://127.0.0.1:8080`)
- `RESOLVER_BASE_URL` (default `http://127.0.0.1:8081`)
- `OIDC_ISSUER` (default `http://127.0.0.1:8082`) used as OIDC issuer base for metadata discovery
- `OIDC4VCI_PROOF_AUD_OVERRIDE` (default empty) optional test-only override for proof JWT `aud`; when set, app logs a warning
- `DID` (default `did:dtg:dev:alice`)
- `VERIFICATION_METHOD_ID` (default `<DID>#key-1`)
- `CLIENT_ID` (default `wallet-ui`)
- `DOMAIN` (default `wallet.local`)
- `REDIRECT_URI` (default `http://<host>:<port>/callback`)
- `SCOPE` (default `openid did_auth`)
- `OIDC4VP_MODE` (default `final`; set to `compat` for legacy JSON direct-post compatibility checks)
- `CREDENTIAL_CONFIGURATION_ID` (default `IdentityCredential`)
- `SIGNING_KEY_PATH` (default `.local/keys/alice/did_ed25519_private.pem`)
- `SAMPLE_APP_LOGIN_SESSION_TTL_MS` (default `900000`; login UX session expiry window in ms)

Example override:

```bash
SAMPLE_APP_PORT=3010 \
DID=did:dtg:dev:bob \
VERIFICATION_METHOD_ID=did:dtg:dev:bob#key-1 \
SIGNING_KEY_PATH=.local/keys/bob/did_ed25519_private.pem \
pnpm --dir apps/sample-rp-wallet start
```

## Troubleshooting

- `proof.jwt audience does not match issuer`
  - By default, proof `aud` is derived from metadata `credential_issuer`.
  - Set `OIDC_ISSUER` to the OIDC bridge issuer URL (usually `http://127.0.0.1:8082` locally).
  - If using `OIDC4VCI_PROOF_AUD_OVERRIDE`, ensure it matches `credential_issuer` unless you are intentionally testing mismatch behavior.
- `proof.jwt nonce does not match c_nonce`
  - Ensure credential issuance uses the latest `cNonce` returned by `/v1/auth/token`.
- `verification method not found for did`
  - Ensure DID is registered with the same `VERIFICATION_METHOD_ID` configured in app.
- `anchorLookup.found = false`
  - Check resolver `/readyz`; in chain mode ensure finality advances and anchor signer is configured.
- 5xx from `/v1/auth/*`
  - Verify resolver and OIDC bridge are both healthy and reachable from gateway.
- `oidc4vp metadata failed ... status=404`
  - Gateway is reachable but does not expose OIDC4 metadata route.
  - Restart stack with `scripts/interop/run_oidc4_ui_demo.sh restart` or restart `api-gateway` from current source.
