# OIDC RP Integration Sample

This runbook demonstrates a full relying-party code flow backed by DID proof verification.

## Dual-Stack Migration Scope

During migration, both flow families remain supported:

- Legacy DID-auth flow (`/authorize`, `/did/challenge`, `/did/verify`, `/token`)
- OIDC4VP + OIDC4VCI flow (`/oidc4vp/*`, `/oidc4vci/*`, `/token` pre-authorized grant)

Use OIDC4VP/OIDC4VCI as the primary path for new integrations, and keep legacy DID-auth only for backward compatibility windows.

## Prerequisites

### Local Service Startup (recommended for auth flow verification)

1. Start resolver in runtime mode (stable for local auth testing):
```bash
RESOLVER_BACKEND=runtime cargo run -p resolver-service
```

2. Start OIDC bridge with durable auth-state storage:
```bash
RESOLVER_BASE_URL=http://127.0.0.1:8081 \
OIDC_AUTH_STATE_BACKEND=redis \
OIDC_AUTH_STATE_REDIS_URL=redis://127.0.0.1:6379/ \
OIDC4VP_LEGACY_REDIRECT_URI_COMPAT=false \
OIDC4VP_LEGACY_TRANSPORT_JSON_COMPAT=false \
OIDC4VCI_LEGACY_CONTRACT_COMPAT=false \
cargo run -p oidc-bridge-service
```

- Final-mode defaults above enforce standards-first behavior:
  - `OIDC4VP_LEGACY_REDIRECT_URI_COMPAT=false`
  - `OIDC4VP_LEGACY_TRANSPORT_JSON_COMPAT=false`
  - `OIDC4VCI_LEGACY_CONTRACT_COMPAT=false`
- For migration compatibility windows, temporarily set these flags to `true` and use the compatibility examples later in this runbook.

3. Start VC service:
```bash
cargo run -p vc-service
```

4. Start API gateway with higher upstream timeout:
```bash
RESOLVER_BASE_URL=http://127.0.0.1:8081 \
OIDC_BASE_URL=http://127.0.0.1:8082 \
VC_BASE_URL=http://127.0.0.1:8083 \
UPSTREAM_TIMEOUT_MS=15000 \
UPSTREAM_RETRIES=2 \
cargo run -p api-gateway
```

5. Verify readiness:
```bash
curl -sS http://127.0.0.1:8081/readyz | jq .
curl -sS http://127.0.0.1:8082/readyz | jq .
curl -sS http://127.0.0.1:8080/readyz | jq .
```

### Optional Browser Sample (RP + Wallet Emulator)

To execute both OIDC4VP/OIDC4VCI and legacy DID-auth from a local UI:

```bash
pnpm --dir apps/sample-rp-wallet start
```

Open `http://127.0.0.1:3000` and run:
- `Setup DID`
- `OIDC4VP + OIDC4VCI` (primary)
- `Legacy DID-auth` (compatibility check)

Detailed sample runbook: `docs/runbooks/sample-rp-wallet-app.md`.

Chain-mode note:
- If you run resolver in chain mode (`RESOLVER_BACKEND=chain`), ensure a healthy local chain backend and advancing finalized head before running `/challenge`.
- OIDC4VP/OIDC4VCI anchoring uses resolver `/v1/anchors`; in chain mode set `CHAIN_ANCHOR_SIGNER_URI` so anchor writes can finalize on-chain.
- For local auth validation, runtime mode is preferred because OIDC resolver lookups are latency-sensitive.

## Multi-Replica Auth-State Configuration (M4-06)

For horizontal OIDC bridge replicas, use a shared durable auth-state backend.

```bash
RESOLVER_BASE_URL=http://127.0.0.1:8081 \
OIDC_AUTH_STATE_BACKEND=redis \
OIDC_AUTH_STATE_REDIS_URL=redis://127.0.0.1:6379/ \
OIDC_AUTH_STATE_REDIS_KEY_PREFIX=oidc-auth-state \
OIDC_AUTH_STATE_REDIS_TIMEOUT_MS=2000 \
OIDC_AUTH_STATE_REDIS_MAX_RETRIES=2 \
OIDC_AUTH_STATE_CLEANUP_INTERVAL_SECONDS=30 \
cargo run -p oidc-bridge-service
```

- `OIDC_AUTH_STATE_BACKEND`:
  - `memory` (default, single-instance only)
  - `sqlite` (local durable store; non-prod)
  - `redis` (production/default shared store)
- `OIDC_AUTH_STATE_SQLITE_PATH`: sqlite file path used when backend is `sqlite`.
- `OIDC_AUTH_STATE_REDIS_URL`: redis endpoint used when backend is `redis`.
- `OIDC_AUTH_STATE_REDIS_KEY_PREFIX`: redis key namespace prefix.
- `OIDC_AUTH_STATE_REDIS_TIMEOUT_MS`: per-operation timeout for redis calls.
- `OIDC_AUTH_STATE_REDIS_MAX_RETRIES`: redis connect retry attempts.
- `OIDC_AUTH_STATE_CLEANUP_INTERVAL_SECONDS`: periodic expired-record cleanup cadence.

### Rollout and Fallback

1. Deploy canary replica with `OIDC_AUTH_STATE_BACKEND=redis`.
2. Confirm `/readyz` reports `"authStateBackend": "redis"` and monitor store error rates.
3. Roll remaining replicas.
4. Roll back by setting `OIDC_AUTH_STATE_BACKEND=memory` and restarting replicas.

Fallback note: switching from shared backend (`redis`) to `memory` drops in-flight auth sessions on restart.

### Store Outage Behavior

Auth-state backend failures are fail-closed:

- challenge issuance, challenge verification, and token exchange return HTTP `503`
- replay protections are never bypassed during storage failures

## Run the Sample

The sample creates (or reuses) a test DID, starts `/authorize`, performs DID challenge+verify, follows authorize redirect semantics, and exchanges code at `/token`.

```bash
RESOLVER_BASE_URL=http://127.0.0.1:8081 \
OIDC_BASE_URL=http://127.0.0.1:8082 \
cargo run -p oidc-bridge-service --example rp_oidc_flow
```

Expected output includes:

- authorize bootstrap payload (`status=challenge_required`)
- verify response with `authorizationCode`
- authorize redirect `Location` header containing `code` and `state`
- token response with `accessToken` and `idToken`

## Flow Summary

1. RP generates PKCE `code_verifier` and `code_challenge` (`S256`).
2. `GET /authorize` initializes OIDC code flow context and DID-auth request parameters.
3. `POST /did/challenge` issues nonce-bound challenge message.
4. Wallet signs challenge message and submits `POST /did/verify`.
5. Service resolves DID key from resolver and validates signature.
6. Service issues short-lived authorization code bound to PKCE challenge.
7. RP calls `GET /authorize?...&code=...` to obtain redirect URL payload.
8. RP exchanges code at `POST /token` with `code_verifier` (client, redirect URI, and PKCE binding enforced).

## Failure Checks

- Invalid or expired authorization code must fail at `/token`.
- Mismatched `client_id` or `redirect_uri` at `/token` must fail.
- Missing or mismatched `code_verifier` for PKCE-bound codes must fail at `/token`.
- Replay or DID mismatch at `/did/verify` must fail.

## OIDC4VP Final-Mode (Standards Transport)

This section uses strict final-mode semantics:
- `responseUri` is required for request-object and validation payloads.
- `direct_post` uses `application/x-www-form-urlencoded`.
- JSON direct-post payloads are rejected when `OIDC4VP_LEGACY_TRANSPORT_JSON_COMPAT=false`.

### 1. Discover verifier metadata

```bash
curl -sS "${BASE_AUTH}/oidc4vp/metadata" | jq .
```

Expected fields:
- `response_modes_supported` includes `direct_post` and `direct_post.jwt`.
- `direct_post_jwt_encryption_supported` is `false` in the current profile.
- `authorization_encryption_alg_values_supported` is an empty array.
- `authorization_encryption_enc_values_supported` is an empty array.

### 2. Create request-object (final-mode)

```bash
OIDC4VP_NONCE="nonce-$(date +%s)"
OIDC4VP_STATE="state-$(date +%s)"
OIDC4VP_SESSION_ID="session-$(date +%s)"
OIDC4VP_RESPONSE_URI="${REDIRECT_URI}"

REQUEST_OBJECT_RESPONSE="$(
  curl -sS "${BASE_AUTH}/oidc4vp/request-object" \
    -H 'content-type: application/json' \
    --data "$(
      jq -n \
        --arg clientId "${CLIENT_ID}" \
        --arg responseUri "${OIDC4VP_RESPONSE_URI}" \
        --arg responseMode "direct_post" \
        --arg nonce "${OIDC4VP_NONCE}" \
        --arg state "${OIDC4VP_STATE}" \
        --arg sessionId "${OIDC4VP_SESSION_ID}" \
        --arg scope "${SCOPE}" \
        '{
          clientId: $clientId,
          responseUri: $responseUri,
          responseMode: $responseMode,
          nonce: $nonce,
          state: $state,
          sessionId: $sessionId,
          scope: $scope,
          dcql: {
            credentials: [{ id: "descriptor-1" }]
          }
        }'
    )"
)"
printf '%s' "${REQUEST_OBJECT_RESPONSE}" | jq .
```

Note: request-object `aud` is derived from `clientId` (custom audience override is rejected in final profile mode).

Capture values:

```bash
REQUEST_OBJECT_ID="$(printf '%s' "${REQUEST_OBJECT_RESPONSE}" | jq -r '.requestObjectId')"
REQUEST_OBJECT_JWT="$(printf '%s' "${REQUEST_OBJECT_RESPONSE}" | jq -r '.requestObject')"
TRANSACTION_ID="$(printf '%s' "${REQUEST_OBJECT_RESPONSE}" | jq -r '.transactionId')"
```

### 3. Validate request-object (final-mode)

```bash
VALIDATE_RESPONSE="$(
  curl -sS "${BASE_AUTH}/oidc4vp/request-object/validate" \
    -H 'content-type: application/json' \
    --data "$(
      jq -n \
        --arg requestObject "${REQUEST_OBJECT_JWT}" \
        --arg requestObjectId "${REQUEST_OBJECT_ID}" \
        --arg clientId "${CLIENT_ID}" \
        --arg responseUri "${OIDC4VP_RESPONSE_URI}" \
        --arg nonce "${OIDC4VP_NONCE}" \
        --arg state "${OIDC4VP_STATE}" \
        --arg sessionId "${OIDC4VP_SESSION_ID}" \
        '{
          requestObject: $requestObject,
          requestObjectId: $requestObjectId,
          clientId: $clientId,
          responseUri: $responseUri,
          nonce: $nonce,
          state: $state,
          sessionId: $sessionId
        }'
    )"
)"
printf '%s' "${VALIDATE_RESPONSE}" | jq .
```

### 4. Submit `direct_post` as standards form payload

```bash
VP_TOKEN="REPLACE_WITH_WALLET_SIGNED_VP_JWT"
PRESENTATION_SUBMISSION="$(
  jq -c -n \
    '[{
      id: "descriptor-1",
      path: "$.vp_token",
      format: "jwt_vp_json"
    }]' \
    | jq -c '{id: "submission-1", descriptor_map: .}'
)"

DIRECT_POST_RESPONSE="$(
  curl -sS "${BASE_AUTH}/oidc4vp/response/direct-post" \
    -H 'content-type: application/x-www-form-urlencoded' \
    --data-urlencode "state=${OIDC4VP_STATE}" \
    --data-urlencode "vp_token=${VP_TOKEN}" \
    --data-urlencode "presentation_submission=${PRESENTATION_SUBMISSION}"
)"
printf '%s' "${DIRECT_POST_RESPONSE}" | jq .
```

Expected:
- response contains `accepted: true`
- `mode` is `direct_post`
- `requestObjectId` and `transactionId` match earlier steps

### 5. Submit `direct_post.jwt` as standards form payload (`response` parameter)

Build `response_jwt` as a compact JWS (`alg=EdDSA`) signed by the wallet key. Required claim bindings:
- `aud` must include `${CLIENT_ID}`
- `state`, `nonce`, `request_object_id`, `transaction_id`, `client_id`, `session_id`
- `exp` must be in the future
- `kid` should be a DID URL (`did:...#key-...`) resolvable by the resolver

```bash
RESPONSE_JWT="REPLACE_WITH_WALLET_SIGNED_DIRECT_POST_JWT"

DIRECT_POST_JWT_RESPONSE="$(
  curl -sS "${BASE_AUTH}/oidc4vp/response/direct-post.jwt" \
    -H 'content-type: application/x-www-form-urlencoded' \
    --data-urlencode "response=${RESPONSE_JWT}" \
    --data-urlencode "state=${OIDC4VP_STATE}"
)"
printf '%s' "${DIRECT_POST_JWT_RESPONSE}" | jq .
```

Expected:
- response contains `accepted: true`
- `mode` is `direct_post.jwt`
- `requestObjectId` and `transactionId` match earlier steps

Trust and interop notes:
- `direct_post.jwt` signature verification supports external wallet keys via DID resolution from JWT `kid`.
- If `kid` matches local signing-key metadata, local-key verification is used for legacy compatibility.
- Encrypted compact JWE (`5`-segment JWT) is currently not enabled and is rejected deterministically.
- Encryption-disabled behavior is explicitly signaled in metadata via:
  - `direct_post_jwt_encryption_supported=false`
  - empty `authorization_encryption_alg_values_supported` / `authorization_encryption_enc_values_supported`.

## OIDC4VP Compatibility-Mode (Migration Only)

Use compatibility-mode only during temporary migration windows:

```bash
OIDC4VP_LEGACY_REDIRECT_URI_COMPAT=true \
OIDC4VP_LEGACY_TRANSPORT_JSON_COMPAT=true \
cargo run -p oidc-bridge-service
```

Legacy JSON direct-post example:

```bash
LEGACY_DIRECT_POST_RESPONSE="$(
  curl -sS "${BASE_AUTH}/oidc4vp/response/direct-post" \
    -H 'content-type: application/json' \
    --data "$(
      jq -n \
        --arg requestObjectId "${REQUEST_OBJECT_ID}" \
        --arg clientId "${CLIENT_ID}" \
        --arg responseUri "${OIDC4VP_RESPONSE_URI}" \
        --arg redirectUri "${REDIRECT_URI}" \
        --arg nonce "${OIDC4VP_NONCE}" \
        --arg state "${OIDC4VP_STATE}" \
        --arg sessionId "${OIDC4VP_SESSION_ID}" \
        --arg transactionId "${TRANSACTION_ID}" \
        --arg vpToken "${VP_TOKEN}" \
        --argjson presentationSubmission "${PRESENTATION_SUBMISSION}" \
        '{
          requestObjectId: $requestObjectId,
          clientId: $clientId,
          responseUri: $responseUri,
          redirectUri: $redirectUri,
          nonce: $nonce,
          state: $state,
          sessionId: $sessionId,
          transactionId: $transactionId,
          vpToken: $vpToken,
          presentationSubmission: $presentationSubmission
        }'
    )"
)"
printf '%s' "${LEGACY_DIRECT_POST_RESPONSE}" | jq .
```

Compatibility mode migration notes:
- Prefer sending both `responseUri` and `redirectUri` during cutover; they must match when both are present.
- Once all clients are final-mode compliant, disable legacy flags and remove JSON direct-post calls.

## OIDC4VCI Issuer Metadata And Credential Offer

Use these steps to validate wallet interoperability requirements for issuer discovery and credential offer retrieval.

### 1. Discover credential issuer metadata

```bash
curl -sS "${BASE_AUTH}/oidc4vci/metadata" | jq .
```

Expected fields:
- `credential_issuer`
- `credential_endpoint`
- `deferred_credential_endpoint`
- `credential_offer_endpoint`
- `credential_configurations_supported`
- `batch_credential_issuance_supported`
- `deferred_credential_supported`
- `multi_proof_supported`
- `deferred_credential_profile` (`strict` by default, `legacy_compat` when migration toggle is enabled)
- `deferred_credential_http_methods_supported`

### 2. Create a credential offer

```bash
OFFER_RESPONSE="$(
  curl -sS "${BASE_AUTH}/oidc4vci/credential-offers" \
    -H 'content-type: application/json' \
    --data "$(
      jq -n \
        --arg credentialConfigurationId "IdentityCredential" \
        --arg credentialSubjectDid "${DID}" \
        --arg preAuthorizedCode "pre-code-$(date +%s)" \
        --arg issuerState "issuer-state-$(date +%s)" \
        '{
          credentialConfigurationId: $credentialConfigurationId,
          credentialSubjectDid: $credentialSubjectDid,
          preAuthorizedCode: $preAuthorizedCode,
          issuerState: $issuerState,
          expiresInSeconds: 300
        }'
    )"
)"
printf '%s' "${OFFER_RESPONSE}" | jq .
```

Capture values:

```bash
OFFER_ID="$(printf '%s' "${OFFER_RESPONSE}" | jq -r '.offerId')"
PRE_AUTHORIZED_CODE="$(printf '%s' "${OFFER_RESPONSE}" | jq -r '.preAuthorizedCode')"
```

### 3. Resolve the offer by URI contract

```bash
curl -sS "${BASE_AUTH}/oidc4vci/credential-offers/${OFFER_ID}" | jq .
```

### 4. Discover pre-authorized auth policy from issuer metadata

```bash
OIDC4VCI_METADATA="$(curl -sS "${BASE_AUTH}/oidc4vci/metadata")"
printf '%s' "${OIDC4VCI_METADATA}" | jq '{
  pre_authorized_grant_anonymous_access_supported,
  pre_authorized_grant_client_authentication_supported
}'
```

Expected policy fields:
- `pre_authorized_grant_anonymous_access_supported`
- `pre_authorized_grant_client_authentication_supported`

### 5. Exchange pre-authorized code (client-identified wallet mode)

```bash
TOKEN_RESPONSE_IDENTIFIED="$(
  curl -sS "${BASE_AUTH}/token" \
    -H 'content-type: application/x-www-form-urlencoded' \
    --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:pre-authorized_code" \
    --data-urlencode "pre-authorized_code=${PRE_AUTHORIZED_CODE}" \
    --data-urlencode "client_id=${CLIENT_ID}"
)"
printf '%s' "${TOKEN_RESPONSE_IDENTIFIED}" | jq .
```

### 6. Exchange pre-authorized code (anonymous wallet mode, when enabled)

```bash
TOKEN_RESPONSE_ANONYMOUS="$(
  curl -sS "${BASE_AUTH}/token" \
    -H 'content-type: application/x-www-form-urlencoded' \
    --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:pre-authorized_code" \
    --data-urlencode "pre-authorized_code=${PRE_AUTHORIZED_CODE}"
)"
printf '%s' "${TOKEN_RESPONSE_ANONYMOUS}" | jq .
```

Compatibility note:
- Standard parameter name is `pre-authorized_code`.
- Temporary migration alias `pre_authorized_code` is still accepted.

If metadata reports `pre_authorized_grant_anonymous_access_supported: false`, the anonymous request above is rejected with `invalid_request`.

Capture nonce from the mode you used:

```bash
TOKEN_RESPONSE="${TOKEN_RESPONSE_IDENTIFIED}" # or "${TOKEN_RESPONSE_ANONYMOUS}"
C_NONCE="$(printf '%s' "${TOKEN_RESPONSE}" | jq -r '.cNonce')"
```

### 7. Rotate `c_nonce` on the same pre-authorized issuance session

Client-identified rotation:

```bash
ROTATED_TOKEN_RESPONSE_IDENTIFIED="$(
  curl -sS "${BASE_AUTH}/token" \
    -H 'content-type: application/x-www-form-urlencoded' \
    --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:pre-authorized_code" \
    --data-urlencode "pre-authorized_code=${PRE_AUTHORIZED_CODE}" \
    --data-urlencode "client_id=${CLIENT_ID}" \
    --data-urlencode "c_nonce=${C_NONCE}"
)"
printf '%s' "${ROTATED_TOKEN_RESPONSE_IDENTIFIED}" | jq .
```

Anonymous rotation (only when anonymous mode is enabled by metadata):

```bash
ROTATED_TOKEN_RESPONSE_ANONYMOUS="$(
  curl -sS "${BASE_AUTH}/token" \
    -H 'content-type: application/x-www-form-urlencoded' \
    --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:pre-authorized_code" \
    --data-urlencode "pre-authorized_code=${PRE_AUTHORIZED_CODE}" \
    --data-urlencode "c_nonce=${C_NONCE}"
)"
printf '%s' "${ROTATED_TOKEN_RESPONSE_ANONYMOUS}" | jq .
```

Set the rotated response variable from the mode you used:

```bash
ROTATED_TOKEN_RESPONSE="${ROTATED_TOKEN_RESPONSE_IDENTIFIED}" # or "${ROTATED_TOKEN_RESPONSE_ANONYMOUS}"
```

Unsupported auth-mode check (`client_secret`) should fail with OAuth error `unauthorized_client`:

```bash
curl -sS "${BASE_AUTH}/token" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:pre-authorized_code" \
  --data-urlencode "pre-authorized_code=${PRE_AUTHORIZED_CODE}" \
  --data-urlencode "client_id=${CLIENT_ID}" \
  --data-urlencode "client_secret=not-supported" | jq .
```

### 8. Submit credential proof(s) and issue SD-JWT VC(s)

For this step, the wallet must sign a proof JWT that includes:
- `iss`/`sub`: subject DID
- `aud`: `credential_issuer` from OIDC4VCI metadata
- `nonce`: latest `c_nonce` from token response

Example immediate request (single credential, using placeholder proof JWT):

```bash
ACCESS_TOKEN="$(printf '%s' "${ROTATED_TOKEN_RESPONSE}" | jq -r '.accessToken')"
LATEST_C_NONCE="$(printf '%s' "${ROTATED_TOKEN_RESPONSE}" | jq -r '.cNonce')"
PROOF_AUD="$(printf '%s' "${OIDC4VCI_METADATA}" | jq -r '.credential_issuer')"
# Build PROOF_JWT so its aud claim equals ${PROOF_AUD}.
PROOF_JWT="REPLACE_WITH_WALLET_SIGNED_PROOF_JWT"

CREDENTIAL_RESPONSE="$(
  curl -sS "${BASE_AUTH}/oidc4vci/credentials" \
    -H 'content-type: application/json' \
    -H "authorization: Bearer ${ACCESS_TOKEN}" \
    --data "$(
      jq -n \
        --arg format "dc+sd-jwt" \
        --arg credentialConfigurationId "IdentityCredential" \
        --arg proofJwt "${PROOF_JWT}" \
        --arg did "${DID}" \
        '{
          format: $format,
          credentialConfigurationId: $credentialConfigurationId,
          proofs: {
            jwt: [$proofJwt]
          },
          credentialSubject: {
            id: $did,
            givenName: "Alice"
          }
        }'
    )"
)"
printf '%s' "${CREDENTIAL_RESPONSE}" | jq .
```

Optional deferred batch request (two credential identifiers, two proofs):

```bash
PROOF_JWT_1="REPLACE_WITH_WALLET_SIGNED_PROOF_JWT_1"
PROOF_JWT_2="REPLACE_WITH_WALLET_SIGNED_PROOF_JWT_2"

DEFERRED_BATCH_RESPONSE="$(
  curl -sS "${BASE_AUTH}/oidc4vci/credentials" \
    -H 'content-type: application/json' \
    -H "authorization: Bearer ${ACCESS_TOKEN}" \
    --data "$(
      jq -n \
        --arg format "dc+sd-jwt" \
        --arg credentialConfigurationId "IdentityCredential" \
        --arg proofJwt1 "${PROOF_JWT_1}" \
        --arg proofJwt2 "${PROOF_JWT_2}" \
        --arg did "${DID}" \
        '{
          format: $format,
          credentialConfigurationId: $credentialConfigurationId,
          credentialIdentifiers: [
            "IdentityCredential:alice:1",
            "IdentityCredential:alice:2"
          ],
          proofs: {
            jwt: [$proofJwt1, $proofJwt2]
          },
          credentialSubject: {
            id: $did,
            givenName: "Alice"
          },
          deferred: true
        }'
    )"
)"
printf '%s' "${DEFERRED_BATCH_RESPONSE}" | jq .

DEFERRED_TRANSACTION_ID="$(printf '%s' "${DEFERRED_BATCH_RESPONSE}" | jq -r '.transactionId')"

DEFERRED_COMPLETED_RESPONSE="$(
  curl -sS "${BASE_AUTH}/oidc4vci/deferred-credentials" \
    -H 'content-type: application/json' \
    -H "authorization: Bearer ${ACCESS_TOKEN}" \
    --data "$(
      jq -n \
        --arg transactionId "${DEFERRED_TRANSACTION_ID}" \
        '{ transactionId: $transactionId }'
    )"
)"
printf '%s' "${DEFERRED_COMPLETED_RESPONSE}" | jq .
```

Compatibility note (migration only):
- If `OIDC4VCI_DEFERRED_LEGACY_COMPAT=true`, deferred completion also accepts legacy transport (`GET`/`POST` with `transaction_id` plus `acceptanceToken` bearer token).

Deterministic error behavior:
- unsupported `credentialConfigurationId` returns HTTP `400`
- unknown offer ID returns HTTP `404`
- expired offer returns HTTP `400`
- replaying pre-authorized token grant without `c_nonce` rotation returns HTTP `409`
- form-urlencoded token failures return OAuth-style payload (`error`, `error_description`)
- credential proof nonce mismatch or signature mismatch returns HTTP `400`
- proof/item cardinality mismatches return HTTP `400`
- deferred transaction mismatches/replay are rejected with deterministic HTTP `400` or `409`

### 9. Verify VC anchor persisted

Extract the credential `jti` (used as `anchorId`) from returned credential JWT and query resolver anchor API:

```bash
CREDENTIAL_JWT="$(
  printf '%s' "${CREDENTIAL_RESPONSE}" \
    | jq -r '.credential // (.credentials[0].credential // empty)'
)"
JTI_SEGMENT="$(printf '%s' "${CREDENTIAL_JWT}" | cut -d'.' -f2)"
CREDENTIAL_CLAIMS="$(printf '%s' "${JTI_SEGMENT}" | tr '_-' '/+' | base64 -d 2>/dev/null || true)"
CREDENTIAL_ID="$(printf '%s' "${CREDENTIAL_CLAIMS}" | jq -r '.jti')"

curl -sS "${BASE_RESOLVER}/v1/anchors/${CREDENTIAL_ID}" | jq .
```

Expected:
- `anchor.anchorId == <credential jti>`
- `anchor.owner == <subject did>`
- `anchor.contentHashHex` matches SHA-256 of credential compact JWT bytes

### OIDC4 Artifact Validation Checklist

Treat the flow as successful only when all checks pass:

- OIDC4VP:
  - request-object response contains `requestObjectId` and `transactionId`.
  - request-object validation returns `valid: true`.
  - direct-post response returns `accepted: true`.
- OIDC4VCI:
  - credential-offer response contains `offerId` and `preAuthorizedCode`.
  - pre-authorized token exchange returns `accessToken` and `cNonce`.
  - immediate credential issuance returns compact JWT in `credential` or `credentials[0].credential`.
  - deferred issuance (when used) returns `transactionId` + `acceptanceToken`, then returns issued `credentials[]` from `/oidc4vci/deferred-credentials`.
- Anchoring:
  - extracted credential `jti` resolves at `/v1/anchors/{jti}`.
  - anchor `owner` equals subject DID used for issuance.

### OIDC4VP DCQL Migration Notes

- During migration, choose exactly one query model per request-object:
  - `presentationDefinition` (compatibility mode), or
  - `dcql` (new profile mode)
- Sending both `presentationDefinition` and `dcql` in the same request is rejected.
- For `dcql`, request-object payload must include a non-empty `credentials` array with unique `id` values.
- Wallet `presentation_submission.descriptor_map[*].id` values must exactly match the requested DCQL credential IDs (no missing/extra IDs).

Example `dcql` payload:

```json
{
  "credentials": [
    { "id": "cred-1" }
  ]
}
```

## Manual API Flow (curl + OpenSSL)

This section shows the same flow manually, including how to generate a DID Ed25519 private key and use it to sign the challenge.

### Prerequisites

- `curl`
- `jq`
- `openssl` (with Ed25519 support)
- resolver (`:8081`), OIDC bridge (`:8082`), and API gateway (`:8080`) running

### 1. Define environment variables

```bash
export BASE_RESOLVER="http://127.0.0.1:8081"
export BASE_AUTH="http://127.0.0.1:8080/v1/auth"
export DID="did:dtg:dev:alice$(date +%s%N)"
export VERIFICATION_METHOD_ID="${DID}#key-1"
export CLIENT_ID="wallet-ui"
export REDIRECT_URI="http://localhost:3000/callback"
export DOMAIN="wallet.local"
export SCOPE="openid did_auth"
export STATE="state-123"
export NONCE="nonce-123"
export CREDENTIAL_IDENTIFIER="IdentityCredential:alice"
export OIDC_ISSUER="http://127.0.0.1:8082"
export AUTHORIZATION_DETAILS="$(
  jq -c -n \
    --arg credentialConfigurationId "IdentityCredential" \
    --arg credentialIdentifier "${CREDENTIAL_IDENTIFIER}" \
    --arg oidcIssuer "${OIDC_ISSUER}" \
    '[{
      type: "openid_credential",
      locations: [$oidcIssuer],
      credential_configuration_id: $credentialConfigurationId,
      credential_identifier: $credentialIdentifier
    }]'
)"
export KEY_DIR=".local/keys/${DID##*:}"
mkdir -p "${KEY_DIR}"
```

### 2. Generate Ed25519 DID key pair

The DID private key is the wallet-held Ed25519 secret used to sign DID-auth challenges. The public key is anchored in the DID document.

```bash
openssl genpkey -algorithm Ed25519 -out "${KEY_DIR}/did_ed25519_private.pem"
openssl pkey -in "${KEY_DIR}/did_ed25519_private.pem" -pubout -out "${KEY_DIR}/did_ed25519_public.pem"
```

Derive 32-byte public key material and encode as `base64:<value>` for DID registration:

```bash
PUBLIC_KEY_B64="$(
  openssl pkey -in "${KEY_DIR}/did_ed25519_private.pem" -pubout -outform DER 2>/dev/null \
    | tail -c 32 \
    | base64 \
    | tr -d '\n'
)"
PUBLIC_KEY_MULTIBASE="base64:${PUBLIC_KEY_B64}"
```

### 3. Register DID in resolver

```bash
curl -sS "${BASE_RESOLVER}/v1/dids" \
  -H 'content-type: application/json' \
  --data "$(
    jq -n \
      --arg did "${DID}" \
      --arg vmid "${VERIFICATION_METHOD_ID}" \
      --arg publicKeyMultibase "${PUBLIC_KEY_MULTIBASE}" \
      '{
        did: $did,
        verificationMethod: [
          {
            id: $vmid,
            controller: $did,
            keyType: "ed25519",
            publicKeyMultibase: $publicKeyMultibase
          }
        ],
        authentication: [$vmid],
        assertionMethod: [$vmid],
        service: [],
        actor: $did
      }'
  )" | jq .
```

### 4. Generate PKCE (S256) values

```bash
CODE_VERIFIER="$(
  printf '%s%s' "$(uuidgen | tr '[:upper:]' '[:lower:]')" "$(uuidgen | tr '[:upper:]' '[:lower:]')" \
    | tr -d '-'
)"
CODE_CHALLENGE="$(
  printf '%s' "${CODE_VERIFIER}" \
    | openssl dgst -sha256 -binary \
    | openssl base64 -A \
    | tr '+/' '-_' \
    | tr -d '='
)"
```

### 5. Start authorization bootstrap

Important: `/authorize` is `GET` with query parameters (`client_id`, `redirect_uri`, etc.). Do not send JSON body for this endpoint.

```bash
curl -sS -G "${BASE_AUTH}/authorize" \
  --data-urlencode "response_type=code" \
  --data-urlencode "client_id=${CLIENT_ID}" \
  --data-urlencode "redirect_uri=${REDIRECT_URI}" \
  --data-urlencode "scope=${SCOPE}" \
  --data-urlencode "nonce=${NONCE}" \
  --data-urlencode "authorization_details=${AUTHORIZATION_DETAILS}" \
  --data-urlencode "domain=${DOMAIN}" \
  --data-urlencode "did=${DID}" \
  --data-urlencode "state=${STATE}" \
  --data-urlencode "code_challenge=${CODE_CHALLENGE}" \
  --data-urlencode "code_challenge_method=S256" | jq .
```

### 6. Request DID challenge

```bash
CHALLENGE_RESPONSE="$(
  curl -sS "${BASE_AUTH}/challenge" \
    -H 'content-type: application/json' \
    --data "$(
      jq -n \
        --arg did "${DID}" \
        --arg clientId "${CLIENT_ID}" \
        --arg domain "${DOMAIN}" \
        --arg audience "${CLIENT_ID}" \
        --arg redirectUri "${REDIRECT_URI}" \
        --arg scope "${SCOPE}" \
        --arg state "${STATE}" \
        --arg nonce "${NONCE}" \
        --argjson authorizationDetails "${AUTHORIZATION_DETAILS}" \
        --arg codeChallenge "${CODE_CHALLENGE}" \
        --arg codeChallengeMethod "S256" \
        '{
          did: $did,
          clientId: $clientId,
          domain: $domain,
          audience: $audience,
          redirectUri: $redirectUri,
          scope: $scope,
          state: $state,
          nonce: $nonce,
          authorizationDetails: $authorizationDetails,
          codeChallenge: $codeChallenge,
          codeChallengeMethod: $codeChallengeMethod
        }'
    )"
)"
printf '%s' "${CHALLENGE_RESPONSE}" | jq .

CHALLENGE_ID="$(printf '%s' "${CHALLENGE_RESPONSE}" | jq -r '.challengeId')"
CHALLENGE_MESSAGE="$(printf '%s' "${CHALLENGE_RESPONSE}" | jq -r '.message')"
```

### 7. Sign challenge with DID private key

```bash
printf '%s' "${CHALLENGE_MESSAGE}" > "${KEY_DIR}/challenge.txt"
openssl pkeyutl -sign -rawin \
  -inkey "${KEY_DIR}/did_ed25519_private.pem" \
  -in "${KEY_DIR}/challenge.txt" \
  -out "${KEY_DIR}/challenge.sig"

SIGNATURE_BASE64="$(base64 < "${KEY_DIR}/challenge.sig" | tr -d '\n')"
```

### 8. Verify challenge and obtain authorization code

```bash
VERIFY_RESPONSE="$(
  curl -sS "${BASE_AUTH}/verify" \
    -H 'content-type: application/json' \
    --data "$(
      jq -n \
        --arg challengeId "${CHALLENGE_ID}" \
        --arg did "${DID}" \
        --arg signatureBase64 "${SIGNATURE_BASE64}" \
        --arg verificationMethodId "${VERIFICATION_METHOD_ID}" \
        '{
          challengeId: $challengeId,
          did: $did,
          signatureBase64: $signatureBase64,
          verificationMethodId: $verificationMethodId
        }'
    )"
)"
printf '%s' "${VERIFY_RESPONSE}" | jq .

AUTHORIZATION_CODE="$(printf '%s' "${VERIFY_RESPONSE}" | jq -r '.authorizationCode')"

if [ -z "${AUTHORIZATION_CODE}" ] || [ "${AUTHORIZATION_CODE}" = "null" ]; then
  echo "verify did not return authorizationCode"
  exit 1
fi
```

### 9. Get redirect semantics from `/authorize` with code

```bash
curl -i -sS -G "${BASE_AUTH}/authorize" \
  --data-urlencode "response_type=code" \
  --data-urlencode "client_id=${CLIENT_ID}" \
  --data-urlencode "redirect_uri=${REDIRECT_URI}" \
  --data-urlencode "scope=${SCOPE}" \
  --data-urlencode "nonce=${NONCE}" \
  --data-urlencode "domain=${DOMAIN}" \
  --data-urlencode "did=${DID}" \
  --data-urlencode "state=${STATE}" \
  --data-urlencode "code_challenge=${CODE_CHALLENGE}" \
  --data-urlencode "code_challenge_method=S256" \
  --data-urlencode "code=${AUTHORIZATION_CODE}"
```

Expected: `307 Temporary Redirect` with a `Location` containing `code` and `state`.
`/authorize?code=...` does not consume the code; `/token` consumes it.

### 10. Exchange authorization code for tokens

OIDC-standard form request:

```bash
curl -sS "${BASE_AUTH}/token" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode "grant_type=authorization_code" \
  --data-urlencode "code=${AUTHORIZATION_CODE}" \
  --data-urlencode "client_id=${CLIENT_ID}" \
  --data-urlencode "redirect_uri=${REDIRECT_URI}" \
  --data-urlencode "code_verifier=${CODE_VERIFIER}" | jq .
```

When `authorization_details` is used in the auth-code flow, the access token is policy-bound for credential issuance. If a detail entry includes `credential_identifier`, include the same identifier in `/oidc4vci/credentials`. If `locations` is provided, use issuer metadata `authorization_servers` values.

Alternative JSON request (also supported):

```bash
curl -sS "${BASE_AUTH}/token" \
  -H 'content-type: application/json' \
  --data "$(
    jq -n \
      --arg grantType "authorization_code" \
      --arg code "${AUTHORIZATION_CODE}" \
      --arg clientId "${CLIENT_ID}" \
      --arg redirectUri "${REDIRECT_URI}" \
      --arg codeVerifier "${CODE_VERIFIER}" \
      '{
        grantType: $grantType,
        code: $code,
        clientId: $clientId,
        redirectUri: $redirectUri,
        codeVerifier: $codeVerifier
      }'
  )" | jq .
```

### 11. Optional signing-key rotation windows

The OIDC bridge supports activation windows per signing key:

- `OIDC_PRIMARY_SIGNING_ACTIVE_FROM`
- `OIDC_PRIMARY_SIGNING_ACTIVE_UNTIL`
- `OIDC_NEXT_SIGNING_ACTIVE_FROM`
- `OIDC_NEXT_SIGNING_ACTIVE_UNTIL`

Each value accepts either unix epoch seconds or RFC3339.
Published JWKS can include overlapping keys while token signing automatically selects the currently active key.

### 12. External RP/wallet interoperability notes

Validated external toolchains:

- RP: Rust `openidconnect` crate (`interoperability_openidconnect_rp_can_exchange_and_verify_id_token`)
- Wallet tooling: OpenSSL Ed25519 signer flow (`scripts/interop/run_polkadot_chain_e2e.sh`)

Known edge cases:

- PKCE strict clients (for example Node `openid-client` default profile) require `code_challenge`/`code_verifier` in this flow; omit neither value.
- Keep `/authorize` on query parameters; body-form encoding on GET can break strict client adapters.
- Preserve challenge message newlines exactly before signing; modified whitespace changes signature verification outcome.

### Troubleshooting

- `missing field client_id`: this happens when `/authorize` parameters are sent in request body. Use `GET` + `-G` + `--data-urlencode` query params.
- `vp anchor mismatch: reference/hash conflict detected`: resolver already has a VP anchor for the same `transaction_id` with different hash/reference. Regenerate request-object + transaction and resubmit.
- `credential anchor mismatch: reference/hash conflict detected`: credential `jti` collided with an existing anchor using different hash/reference. Retry issuance with a fresh flow.
- `resolver anchor upsert returned status ...`: resolver anchor API is unavailable or rejected write; confirm resolver readiness and (chain mode) `CHAIN_ANCHOR_SIGNER_URI` configuration.
- `zsh: parse error near ')'`: usually caused by mixing JSON body syntax into a `GET` curl command. Keep `/authorize` as query params only.
- `jq: parse error ... control characters`: use `printf '%s' "$JSON"` instead of `echo "$JSON"` when piping stored JSON responses to `jq` in `zsh`.
- `upstream oidc request timed out after 2s` from gateway: restart API gateway with `UPSTREAM_TIMEOUT_MS=15000` (or higher).
- `resolver request failed: error sending request ... /v1/dids/{did}` from `/challenge`: OIDC could not complete resolver lookup in time. Check resolver health and lookup latency (`curl -w '%{time_total}' .../v1/dids/{did}`), or use resolver runtime mode locally.
- `resolver returned non-success status: 500 Internal Server Error` from `/challenge`: call resolver directly (`curl -i http://127.0.0.1:8081/v1/dids/{did}`) to inspect root cause.
- `RPC error ... UnknownBlock: State already discarded`: chain node is pruning historical state needed for event replay. Restart local chain with archive pruning.
- `code_verifier is required for this authorization code` or `code_verifier does not match code_challenge`: ensure the same PKCE verifier/challenge pair is reused across `/authorize`, `/challenge`, and `/token`.
- `RPC error ... Priority is too low (1014)`: tx-pool priority/nonce contention for signer account. Ensure a single resolver writer, use a fresh DID, and retry.
- `invalid authorization code` at `/token`: code is missing, expired, already used, or lost after OIDC restart. Check `authorizationCode` from `/verify`, exchange immediately, and prefer `OIDC_AUTH_STATE_BACKEND=sqlite`.
- Key safety: never commit `did_ed25519_private.pem`; use HSM/KMS or wallet secure enclave for production custody.
