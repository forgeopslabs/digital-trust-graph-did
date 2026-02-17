# API Endpoints

## Resolver Service (`:8081`)

- `GET /healthz`
- `GET /readyz`
- `GET /v1/capabilities`
- `POST /v1/dids`
- `GET /v1/dids/{did}`
- `GET /v1/dids/{did}?atBlock={n}` (runtime or chain backend)
- `GET /v1/identifiers/{did}` (DID resolution envelope)
- `GET /v1/dereference?didUrl={did-url}` (DID URL dereferencing envelope)
- `POST /v1/anchors`
- `GET /v1/anchors/{anchorId}`
- `GET /v1/anchors?owner={owner}`
- `PATCH /v1/dids/{did}`
- `GET /v1/dids/{did}/history`
- `GET /v1/dids/{did}/history?atBlock={n}` (runtime or chain backend)
- `POST /v1/dids/{did}/rotate-key`
- `POST /v1/dids/{did}/deactivate`
- `POST /v1/dids/{did}/recover`
- `POST /v1/tx-intents/dids`
- `POST /v1/tx-intents/dids/{did}/update`
- `POST /v1/tx-intents/dids/{did}/rotate-key`
- `POST /v1/tx-intents/dids/{did}/deactivate`
- `POST /v1/tx-intents/dids/{did}/recover`
- `GET /v1/tx-status/{extrinsicHash}`

Resolver backend mode:
- `RESOLVER_BACKEND=inmemory` (default)
- `RESOLVER_BACKEND=runtime` (uses `did-runtime` dispatch and block snapshots)
- `RESOLVER_BACKEND=chain` (uses `did-chain-client` event replay + typed storage reads)
  - required env: `CHAIN_WS_URL` (default `ws://127.0.0.1:9944`)
  - optional env: `CHAIN_ANCHOR_SIGNER_URI` (enables direct on-chain anchor writes via `POST /v1/anchors`)

Migration and capability negotiation env vars:
- `MIGRATION_STAGE` (default `full_cutover`)
- `LEGACY_WRITE_COMPATIBILITY_ENABLED` (default `false`)
- `MIGRATION_COMPAT_WINDOW_END_UTC` (optional RFC3339 timestamp string)

Backward-compatible DID model additions in `v1`:
- `POST /v1/dids` accepts optional fields:
  - `controllers`
  - `alsoKnownAs`
  - `keyAgreement`
  - `capabilityInvocation`
  - `capabilityDelegation`
- `POST /v1/dids/{did}/recover` accepts optional fields:
  - `controller`
  - `controllers`
  - `alsoKnownAs`
  - `keyAgreement`
  - `capabilityInvocation`
  - `capabilityDelegation`
- Legacy clients that omit these fields remain supported; omitted arrays default to `[]`.

Chain mode write behavior:
- `POST /v1/dids`, `PATCH /v1/dids/{did}`, `POST /rotate-key`, `POST /deactivate`, and `POST /recover` are blocked in `RESOLVER_BACKEND=chain`.
- Those routes return `400` and instruct callers to use tx-intent endpoints.
- Wallet clients must request a tx intent, sign/submit the extrinsic, then poll tx status.
- `POST /v1/anchors` in chain mode requires resolver to run with `CHAIN_ANCHOR_SIGNER_URI`; otherwise it returns a signer-required failure.

Capability negotiation contract (`GET /v1/capabilities`):

```json
{
  "backend": "chain",
  "capabilityVersion": "2026-02-16",
  "writeFlow": {
    "mode": "wallet_tx_intent_only",
    "txIntentRequired": true,
    "txIntentEndpoints": [
      "/v1/tx-intents/dids",
      "/v1/tx-intents/dids/{did}/update",
      "/v1/tx-intents/dids/{did}/rotate-key",
      "/v1/tx-intents/dids/{did}/deactivate",
      "/v1/tx-intents/dids/{did}/recover"
    ],
    "txStatusEndpoint": "/v1/tx-status/{extrinsicHash}",
    "directMutationEndpoints": [
      "/v1/dids",
      "/v1/dids/{did}",
      "/v1/dids/{did}/rotate-key",
      "/v1/dids/{did}/deactivate",
      "/v1/dids/{did}/recover"
    ],
    "directMutationEndpointsEnabled": false
  },
  "anchorFlow": {
    "endpoints": [
      "/v1/anchors",
      "/v1/anchors/{anchorId}"
    ],
    "onChainPersistence": true
  },
  "migration": {
    "stage": "full_cutover",
    "legacyWriteCompatibilityEnabled": false,
    "compatibilityWindowEndUtc": null
  }
}
```

Tx-intent response contract (`POST /v1/tx-intents/...`):

```json
{
  "operation": "did.create",
  "did": "did:dtg:dev:alice",
  "signerAccount": "5F...",
  "signerPayloadHex": "0x...",
  "callDataHex": "0x...",
  "nonce": 7,
  "genesisHash": "0x...",
  "specVersion": 1,
  "transactionVersion": 1,
  "security": {
    "intentId": "uuid",
    "intentDigestSha256": "0x...",
    "signerPayloadDigestSha256": "0x...",
    "callDataDigestSha256": "0x...",
    "issuedAt": "2026-02-16T00:00:00Z",
    "expiresAt": "2026-02-16T00:02:00Z"
  }
}
```

Anchor upsert contract (`POST /v1/anchors`):
- `anchorId` (string; unique anchor key, for example `vc:<uuid>` or `vp:<transaction_id>`)
- `owner` (string; DID/session owner identifier)
- `artifactType` (`0` = VC, `1` = VP)
- `encryptedReference` (string; encrypted/off-chain reference pointer)
- `contentHashHex` (`0x`-prefixed SHA-256 digest; 32 bytes)
- `status` (`0` active, `1` revoked, `2` verified)

Anchor query contracts:
- `GET /v1/anchors/{anchorId}` -> `{ "anchor": { ... } }`
- `GET /v1/anchors?owner=<owner>` -> `{ "owner": "<owner>", "anchors": [ ... ] }`

Wallet-signed mutation quickstart (create):

```bash
BASE_GATEWAY="http://127.0.0.1:8080"
DID="did:dtg:dev:alice"
SIGNER_ACCOUNT="$(
  cargo run -q -p did-chain-client --example wallet_tx_intent_submit -- \
    account --signer-uri //Alice | jq -r '.signerAccount'
)"

CREATE_INTENT="$(
  jq -n \
    --arg did "${DID}" \
    --arg vm "${DID}#key-1" \
    --arg signerAccount "${SIGNER_ACCOUNT}" \
    '{
      did: $did,
      controller: $did,
      verificationMethod: [{
        id: $vm,
        controller: $did,
        keyType: "ed25519",
        publicKeyMultibase: "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
      }],
      authentication: [$vm],
      assertionMethod: [$vm],
      service: [],
      actor: $did,
      signerAccount: $signerAccount
    }'
)"

curl -sS "${BASE_GATEWAY}/v1/tx-intents/dids" \
  -H 'content-type: application/json' \
  --data "${CREATE_INTENT}" > /tmp/intent-create.json

cargo run -q -p did-chain-client --example wallet_tx_intent_submit -- \
  sign-submit \
  --ws-url ws://127.0.0.1:9944 \
  --signer-uri //Alice \
  --intent-file /tmp/intent-create.json
```

The submit command returns `receipt.extrinsicHash`; use it with `/v1/tx-status/{extrinsicHash}`.

Tx-status response contract (`GET /v1/tx-status/{extrinsicHash}`):
- Optional query: `blockHash=0x...` to check a specific block.
- Without `blockHash`, resolver scans recent finalized blocks.

```json
{
  "extrinsicHash": "0x...",
  "blockHash": "0x...",
  "blockNumber": 42,
  "included": true,
  "finalized": true,
  "status": "finalized"
}
```

`status` values:
- `not_found`
- `in_block`
- `finalized`

Expected handling:
- `not_found`: wait and retry (transaction may still be propagating).
- `in_block`: included but not finalized; continue polling.
- `finalized`: terminal success for write flow.

### DID Representation And Content Negotiation (`#20`)

The standards-oriented resolver endpoints (`/v1/identifiers/{did}` and `/v1/dereference`) support explicit DID representation negotiation using `Accept`.

Supported `Accept` values:
- `application/did+json` (default when `Accept` is omitted or wildcard)
- `application/did+ld+json`
- `application/ld+json;profile="https://www.w3.org/ns/did/v1"` (treated as DID JSON-LD)

Canonical JSON-LD behavior:
- When JSON-LD is selected, resolver injects `@context: ["https://www.w3.org/ns/did/v1"]` into returned DID document/content stream objects.
- The selected representation is echoed in `didResolutionMetadata.contentType` or `dereferencingMetadata.contentType`.

Unsupported representation request:
- HTTP `406 Not Acceptable`
- Resolution envelope error:
  - `didResolutionMetadata.error = "representation-not-supported"`
- Dereference envelope error:
  - `dereferencingMetadata.error = "representation-not-supported"`

Example (plain DID JSON):

```bash
curl -sS \
  -H 'Accept: application/did+json' \
  "http://127.0.0.1:8081/v1/identifiers/did:dtg:dev:alice"
```

Expected envelope fragment:

```json
{
  "didDocument": { "id": "did:dtg:dev:alice" },
  "didResolutionMetadata": { "contentType": "application/did+json" }
}
```

Example (DID JSON-LD):

```bash
curl -sS \
  -H 'Accept: application/did+ld+json' \
  "http://127.0.0.1:8081/v1/identifiers/did:dtg:dev:alice"
```

Expected envelope fragment:

```json
{
  "didDocument": {
    "@context": ["https://www.w3.org/ns/did/v1"],
    "id": "did:dtg:dev:alice"
  },
  "didResolutionMetadata": { "contentType": "application/did+ld+json" }
}
```

Example (unsupported representation):

```bash
curl -i -sS \
  -H 'Accept: application/xml' \
  "http://127.0.0.1:8081/v1/identifiers/did:dtg:dev:alice"
```

## OIDC Bridge Service (`:8082`)

- `GET /healthz`
- `GET /readyz`
- `GET /.well-known/openid-configuration`
- `GET /.well-known/openid-configuration/oidc4vp`
- `GET /.well-known/openid-configuration/oidc4vci`
- `GET /.well-known/openid-credential-issuer`
- `GET /jwks.json`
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

`GET /authorize` query fields:
- `response_type` (must be `code`)
- `client_id`
- `redirect_uri`
- `state` (optional)
- `scope` (optional)
- `nonce` (optional)
- `authorization_details` (optional JSON array; each item must use `type: "openid_credential"` and include `credential_configuration_id`; optional `credential_identifier`)
- `did` (required when initiating DID-auth bootstrap)
- `domain` (required when initiating DID-auth bootstrap)
- `code` (optional; when present, endpoint returns redirect response)

Wire-format notes:
- `/authorize` accepts query parameters only (HTTP `GET`); do not send JSON request body.
- `/authorize` field names are snake_case (`client_id`, `redirect_uri`).
- `/did/challenge` and `/did/verify` expect JSON with camelCase fields (`clientId`, `redirectUri`, etc.).
- `/token` accepts either:
  - JSON body with camelCase fields (`grantType`, `clientId`, `redirectUri`)
  - `application/x-www-form-urlencoded` body with OIDC-standard snake_case fields (`grant_type`, `client_id`, `redirect_uri`)
- `/token` response shape follows request interoperability mode:
  - form-urlencoded requests return OIDC snake_case token fields (`access_token`, `id_token`, `token_type`, `expires_in`)
  - JSON requests return camelCase token fields (`accessToken`, `idToken`, `tokenType`, `expiresIn`) for backward compatibility
- `/token` may include OIDC4VCI nonce fields in either mode:
  - camelCase: `cNonce`, `cNonceExpiresIn`
  - snake_case: `c_nonce`, `c_nonce_expires_in`
- Form-urlencoded token errors follow OAuth/OIDC error payload shape (`error`, `error_description`).
- `/readyz` includes auth-state backend diagnostics:
  - `authStateBackend`
  - `challengeStoreSize`
  - `authCodeStoreSize`
- auth-state store failures are fail-closed:
  - `/did/challenge`, `/did/verify`, and `/token` return HTTP `503` if store access fails
- OIDC4VP dual-stack:
  - `/.well-known/openid-configuration/oidc4vp` publishes verifier metadata (`response_modes_supported`, `request_object_endpoint`, `request_object_signing_alg_values_supported`).
  - `/oidc4vp/request-object` generates signed request objects (`oauth-authz-req+jwt`) with nonce/state/session binding and supports either `presentation_definition` or `dcql` query contracts.
  - `/oidc4vp/request-object/validate` verifies signature, expiry, and nonce/state/session binding with replay protection.
  - `/oidc4vp/response/direct-post` validates `vp_token` + `presentation_submission` semantics, enforces request-object transaction binding, enforces DCQL descriptor-map mapping when DCQL is used, and anchors VP reference/hash via resolver anchor API.
  - `/oidc4vp/response/direct-post.jwt` validates signed JWT response payload, checks transaction binding, rejects replay/tampered submissions, and enforces anchored reference/hash parity when anchor already exists.
- OIDC4VCI issuer and offer flow:
  - `/.well-known/openid-credential-issuer` and `/.well-known/openid-configuration/oidc4vci` publish issuer metadata (`credential_endpoint`, `credential_offer_endpoint`, `credential_configurations_supported`).
  - OIDC metadata advertises credential-authorization capabilities via:
    - `authorization_details_types_supported: ["openid_credential"]`
    - `credential_identifiers_supported: true`
  - `/oidc4vci/credential-offers` creates pre-authorized credential offers bound to issuer-supported credential configuration IDs.
  - `/oidc4vci/credential-offers/{offer_id}` serves the offer document for URI-based wallet retrieval.
  - `/oidc4vci/credentials` validates proof JWT (`aud`, `iss`, `nonce`, signature), enforces `access_token` scope + session binding, enforces token-bound `authorization_details`/`credential_identifier` policy, rotates `c_nonce`, issues `vc+sd-jwt` credential payload, and anchors VC reference/hash via resolver anchor API.
  - Phase-1 policy is explicit and deterministic:
    - deferred issuance (`deferred=true`) is rejected (`400`)
    - multi-credential batch (`credential_configuration_ids` length > 1) is rejected (`400`)
  - Unsupported credential configuration IDs are rejected deterministically (HTTP `400`), unknown offers return HTTP `404`, and expired offers return HTTP `400`.

`POST /did/challenge` request fields:
- `did`
- `clientId`
- `domain`
- `audience` (optional; defaults to `clientId`)
- `redirectUri` (optional)
- `state` (optional)
- `scope` (optional)
- `nonce` (optional)
- `authorizationDetails` or `authorization_details` (optional; same policy as `/authorize` query parameter)

Finality-gated OIDC behavior:
- `POST /did/challenge` resolves the DID at resolver finalized head and binds the challenge to a DID snapshot (`version`, `controller(s)`, finalized block).
- `POST /did/verify` rejects stale challenges when DID state changes between challenge and verify (for example deactivation or key rotation).
- `POST /token` re-checks DID finalized state against the authorization-code snapshot and rejects stale codes if DID state changed after verify.
- JWT claims include DID verification snapshot fields: `did_version`, `did_controller`, `did_verified_block`; ID token also includes `did_verification_method`.

`POST /did/verify` request fields:
- `challengeId`
- `did`
- `signatureBase64`
- `verificationMethodId`

`POST /token` request fields:
- `grantType` or `grant_type`:
  - `authorization_code`
  - `urn:ietf:params:oauth:grant-type:pre-authorized_code`
- `code` (required for `authorization_code`)
- `preAuthorizedCode` or `pre_authorized_code` (required for pre-authorized grant)
- `txCode` or `tx_code` (required when credential offer declares `tx_code` policy)
- `clientId` or `client_id`:
  - required for `authorization_code`
  - for pre-authorized grant: optional only when metadata advertises `pre-authorized_grant_anonymous_access_supported: true`
- `redirectUri` or `redirect_uri` (required when code was minted with redirect URI binding)
- `clientSecret` or `client_secret` is not supported (token endpoint rejects with OAuth error `unauthorized_client`)
- `cNonce` or `c_nonce` (required when rotating nonce on pre-authorized token session)

Pre-authorized grant auth policy is advertised by metadata fields:
- `pre-authorized_grant_anonymous_access_supported`
- `pre-authorized_grant_client_authentication_supported`

Authorization-code credential policy is advertised by metadata fields:
- `authorization_details_types_supported`
- `credential_identifiers_supported`

`GET /oidc4vci/nonce` and `POST /oidc4vci/nonce`:
- require `Authorization: Bearer <access token>`
- rotate/issue nonce for the bound issuance session
- response fields:
  - `c_nonce`
  - `c_nonce_expires_in`
- deterministic OAuth-style errors:
  - nonce expiry/mismatch issues: `invalid_proof`
  - missing/invalid token or missing session binding: `invalid_token`

`POST /oidc4vp/request-object` request fields:
- `clientId` or `client_id`
- `responseUri` or `response_uri`
- `redirectUri` or `redirect_uri` (optional legacy fallback; must match `responseUri` when both are sent)
- `responseMode` or `response_mode` (`direct_post` or `direct_post.jwt`)
- `nonce`
- `state`
- `sessionId` or `session_id`
- `scope` (optional)
- `audience` (optional)
- `presentationDefinition` or `presentation_definition` (optional)
- `dcql` (optional JSON object; must include non-empty `credentials` array with unique non-empty `id` values)
- `expiresInSeconds` or `expires_in_seconds` (optional; default from `OIDC4VP_REQUEST_OBJECT_TTL_SECONDS`)

OIDC4VP query coexistence policy:
- `presentation_definition` and `dcql` are mutually exclusive during migration.
- If both are provided, request-object creation is rejected with deterministic HTTP `400`.

`POST /oidc4vp/request-object` response fields:
- `requestObject`
- `requestUri`
- `requestObjectId`
- `transactionId`
- `responseUri`
- `expiresAt`
- `nonce`
- `state`
- `sessionId`

`POST /oidc4vp/request-object/validate` request fields:
- `requestObject` or `request_object`
- `requestObjectId` or `request_object_id`
- `clientId` or `client_id`
- `responseUri` or `response_uri`
- `redirectUri` or `redirect_uri` (optional legacy fallback; must match `responseUri` when both are sent)
- `nonce`
- `state`
- `sessionId` or `session_id`

`POST /oidc4vp/response/direct-post` request fields:
- `state`
- `vpToken` or `vp_token` (compact JWT expected)
- `presentationSubmission` or `presentation_submission` (JSON object encoded in form payload)
- `id_token` (optional, passthrough)

When request-object used `dcql`:
- `presentation_submission.descriptor_map[*].id` must exactly match requested `dcql.credentials[*].id` set.
- missing or extra descriptor IDs are rejected with deterministic HTTP `400`.

Standard transport (recommended):
- `Content-Type: application/x-www-form-urlencoded`
- parameters: `state`, `vp_token`, `presentation_submission`

Legacy JSON transport (compatibility mode only):
- `requestObjectId` or `request_object_id`
- `clientId` or `client_id`
- `responseUri` or `response_uri`
- `redirectUri` or `redirect_uri`
- `nonce`
- `state`
- `sessionId` or `session_id`
- `transactionId` or `transaction_id`
- `vpToken` or `vp_token`
- `presentationSubmission` or `presentation_submission`

`POST /oidc4vp/response/direct-post.jwt` request fields:
- standard transport: `Content-Type: application/x-www-form-urlencoded`, parameter `response` (signed JWT)
- optional `state` form parameter (validated against JWT `state` when both are provided)
- legacy JSON compat: `responseJwt` or `response_jwt`

OIDC4VP legacy fallback toggle:
- `OIDC4VP_LEGACY_REDIRECT_URI_COMPAT=true` (default): allows `redirectUri`-only requests during migration.
- `OIDC4VP_LEGACY_REDIRECT_URI_COMPAT=false`: enforces `responseUri` and rejects redirect-only payloads.
- `OIDC4VP_LEGACY_TRANSPORT_JSON_COMPAT=true` (default): allows legacy JSON direct-post payloads.
- `OIDC4VP_LEGACY_TRANSPORT_JSON_COMPAT=false`: enforces standards-aligned form transport (`direct_post` and `direct_post.jwt`).

`POST /oidc4vci/credential-offers` request fields:
- `credentialConfigurationId` or `credential_configuration_id` (must be in issuer metadata `credential_configurations_supported`)
- `credentialSubjectDid` or `credential_subject_did` (DID subject for issuance session binding)
- `preAuthorizedCode` or `pre_authorized_code` (optional; generated if omitted)
- `issuerState` or `issuer_state` (optional; generated if omitted)
- `txCode` or `tx_code` (optional object with `inputMode`/`input_mode` and `length`)
- `expiresInSeconds` or `expires_in_seconds` (optional; default from `OIDC4VCI_OFFER_TTL_SECONDS`)

`POST /oidc4vci/credential-offers` response fields:
- `offerId`
- `credentialOfferUri` (OIDC4VCI URI format with encoded `credential_offer_uri`)
- `credentialOfferEndpoint`
- `credentialOffer`
- `preAuthorizedCode`
- `expiresAt`

`GET /oidc4vci/credential-offers/{offer_id}` response:
- returns `credential_offer` document payload used by wallet retrieval.

`POST /oidc4vci/credentials` request fields:
- `Authorization: Bearer <access_token>` header (required)
- `format` (must be `vc+sd-jwt`)
- `credentialConfigurationId` or `credential_configuration_id`
- `credentialConfigurationIds` or `credential_configuration_ids` (optional; must resolve to a single ID in phase 1)
- `credentialIdentifier` or `credential_identifier` (optional; required when token `authorization_details` constrain issuance to specific identifiers)
- `credentialIdentifiers` or `credential_identifiers` (optional alias; must resolve to a single ID in phase 1)
- `proof`:
  - `proofType` or `proof_type` (must be `jwt`)
  - `jwt` (proof JWT signed by subject DID verification method)
- `credentialSubject` or `credential_subject` (optional object; default is `{ "id": "<did>" }`)
- `deferred` (optional; `true` rejected in phase 1)

`POST /oidc4vci/credentials` response fields:
- `format`
- `credential` (signed `vc+sd-jwt` compact JWT)
- `deferred` (`false` in phase 1)
- `cNonce` / `c_nonce`
- `cNonceExpiresIn` / `c_nonce_expires_in`

Credential authorization enforcement:
- if `access_token.authorization_details` is present, requested `credential_configuration_id` must be authorized by at least one detail entry.
- if authorized detail entries for a configuration contain only `credential_identifier`-scoped entries, request must include a matching `credential_identifier`.
- mismatched/over-privileged configuration or identifier requests are rejected with deterministic HTTP `400`.

## API Gateway (`:8080`)

- `GET /healthz`
- `GET /readyz`
- `GET /v1/capabilities`
- `GET /v1/dids/{did}`
- `GET /v1/identifiers/{did}`
- `GET /v1/dereference?didUrl={did-url}`
- `POST /v1/tx-intents/dids`
- `POST /v1/tx-intents/dids/{did}/update`
- `POST /v1/tx-intents/dids/{did}/rotate-key`
- `POST /v1/tx-intents/dids/{did}/deactivate`
- `POST /v1/tx-intents/dids/{did}/recover`
- `GET /v1/tx-status/{extrinsic_hash}`
- `POST /v1/anchors`
- `GET /v1/anchors/{anchor_id}`
- `GET /v1/anchors?owner={owner}`
- `GET /v1/auth/authorize`
- `POST /v1/auth/challenge`
- `POST /v1/auth/verify`
- `POST /v1/auth/token`
- `GET /v1/auth/oidc4vp/metadata`
- `GET /v1/auth/oidc4vci/metadata`
- `POST /v1/auth/oidc4vci/credential-offers`
- `GET /v1/auth/oidc4vci/credential-offers/{offer_id}`
- `POST /v1/auth/oidc4vci/credentials`
- `POST /v1/auth/oidc4vp/request-object`
- `POST /v1/auth/oidc4vp/request-object/validate`
- `POST /v1/auth/oidc4vp/response/direct-post`
- `POST /v1/auth/oidc4vp/response/direct-post.jwt`
- `POST /v1/vc/issue`
- `POST /v1/vc/verify`
- `POST /v1/vc/revoke`
- `GET /v1/vc/status/{credential_id}`
- `POST /graphql`
- `GET /graphql/playground`

Gateway capability negotiation contract (`GET /v1/capabilities`):

```json
{
  "capabilityVersion": "2026-02-16",
  "resolver": {
    "backend": "chain",
    "writeFlow": {
      "mode": "wallet_tx_intent_only"
    }
  },
  "gateway": {
    "migrationStage": "full_cutover",
    "legacyWriteCompatibilityEnabled": false,
    "compatibilityWindowEndUtc": null,
    "capabilitiesEndpoint": "/v1/capabilities"
  }
}
```

### DID Resolution Envelope Contract (`#21`)

`GET /v1/identifiers/{did}` response shape:

```json
{
  "didDocument": {
    "id": "did:dtg:dev:alice"
  },
  "didResolutionMetadata": {
    "contentType": "application/did+json",
    "error": null,
    "message": null
  },
  "didDocumentMetadata": {
    "versionId": "1",
    "deactivated": false
  }
}
```

`GET /v1/dereference?didUrl=did:dtg:dev:alice#key-1` response shape:

```json
{
  "dereferencingMetadata": {
    "contentType": "application/did+json",
    "error": null,
    "message": null
  },
  "contentStream": {
    "id": "did:dtg:dev:alice#key-1"
  },
  "contentMetadata": {}
}
```

Standard error mapping for resolution/dereferencing:
- `invalid-did`
- `invalid-did-url`
- `not-found`
- `deactivated`
- `representation-not-supported`

The same envelope endpoints are exposed directly by resolver service (`:8081`) and proxied by API gateway (`:8080`).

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
  - `ABUSE_LIMIT_BACKEND`
  - `ABUSE_LIMIT_SQLITE_PATH`
  - `ABUSE_LIMIT_REDIS_URL`
  - `ABUSE_LIMIT_REDIS_KEY_PREFIX`
  - `ABUSE_LIMIT_REDIS_TIMEOUT_MS`
  - `ABUSE_LIMIT_REDIS_RETRIES`
  - `ABUSE_BURST_WINDOW_SECONDS`
  - `ABUSE_BURST_MAX_REQUESTS`
  - `ABUSE_SUSTAINED_WINDOW_SECONDS`
  - `ABUSE_SUSTAINED_MAX_REQUESTS`
  - `ABUSE_LOCKDOWN_PROFILE`
  - `ABUSE_LIMIT_CLEANUP_INTERVAL_SECONDS`
- gateway layered keys:
  - endpoint scope
  - source IP
  - `client_id` (when available)
  - DID (when available)
- rejection contract:
  - HTTP `429`
  - `{ "code": "429", "message": "rate limit exceeded for <scope>; retry in <window> seconds" }`
