# Rust SDK Usage

The Rust SDK crate is `did-sdk-rust` (`sdk/rust`).

## Capabilities

- Typed DID lifecycle APIs:
  - create/update/rotate/deactivate/recover
  - resolve (latest and at block)
  - history (latest and at block)
- Typed auth APIs:
  - DID challenge request
  - DID signature verification
  - OIDC token exchange
- Typed OIDC4VP APIs:
  - verifier metadata fetch
  - request-object create/validate
  - response submit (`direct_post` and `direct_post.jwt`)
  - standards-form response submit helpers:
    - `oidc4vp_submit_direct_post_form`
    - `oidc4vp_submit_direct_post_jwt_form`
- Typed OIDC4VCI APIs:
  - issuer metadata fetch
  - credential-offer create/get
  - credential issuance with bearer access token
  - deferred credential completion:
    - `oidc4vci_complete_deferred_credential` (POST body `{ transactionId }`)
    - `oidc4vci_get_deferred_credential` (GET query `transaction_id`)
- Typed VC APIs:
  - JWT VC issue
  - JWT VC verification
  - JWT VC revocation
  - VC revocation/status lookup
- Chain external signer APIs (`did-chain-client`):
  - tx-intent builders for DID lifecycle writes
  - signer payload decode helpers for offline wallets
  - externally signed extrinsic submission (`submit_signed_extrinsic[_hex]`)
- Typed error model with operation context (`DidClientError`).
- Retry-safe request pattern:
  - GET operations retry automatically according to client config.
  - POST/PATCH operations retry only when explicit `RequestOptions::retry_safe(...)` is used.

## Client Configuration

```rust
use did_sdk_rust::{DidClient, DidClientConfig};
use std::time::Duration;

let client = DidClient::with_config(
    "http://127.0.0.1:8080",
    DidClientConfig {
        timeout: Duration::from_secs(2),
        max_retries: 1,
    },
);
```

## Examples

- Backend integration example:
```bash
cargo run -p did-sdk-rust --example backend_integration
```

- CLI resolve example:
```bash
cargo run -p did-sdk-rust --example cli_resolve -- did:dtg:dev:alice
```

- OIDC4VP/OIDC4VCI flow example:
```bash
PROOF_JWT='<wallet-proof-jwt>' cargo run -p did-sdk-rust --example oidc4vp_oidc4vci_flow
```

## Dual-Stack Migration Notes

- Legacy DID-auth methods remain available and unchanged:
  - `request_challenge`
  - `verify_challenge`
  - `exchange_token`
- For external OIDC RP profiles on authorization-code flow, use PKCE `S256` fields in typed requests:
  - `ChallengeRequest { code_challenge, code_challenge_method: Some("S256".to_string()), ... }`
  - `TokenRequest { code_verifier, ... }`
- During migration, keep RP integrations on DID-auth if needed, while onboarding wallets/RPs to OIDC4VP + OIDC4VCI with:
  - `oidc4vp_*` methods for verifier interactions.
  - `oidc4vci_*` methods for issuer/credential interactions.
- OIDC4VP request/validation/direct-post payloads now use `responseUri` as the primary URI binding.
  - Optional legacy `redirectUri` fallback remains available while `OIDC4VP_LEGACY_REDIRECT_URI_COMPAT=true`.
  - Set `OIDC4VP_LEGACY_REDIRECT_URI_COMPAT=false` in the OIDC bridge to enforce strict `responseUri`-only submissions.
- OIDC4VP direct-post transport defaults should be standards form payloads:
  - `oidc4vp_submit_direct_post_form` sends `application/x-www-form-urlencoded` with `state`, `vp_token`, `presentation_submission`.
  - `oidc4vp_submit_direct_post_jwt_form` sends `application/x-www-form-urlencoded` with `response` (+ optional `state`).
  - Legacy JSON submit methods remain available for temporary migration windows (`OIDC4VP_LEGACY_TRANSPORT_JSON_COMPAT=true`).
- If you use OIDC4VCI credential issuance, pass the wallet access token from `/v1/auth/token` into `oidc4vci_issue_credential`.
- For deferred issuance responses (`deferred=true` + `transactionId`), complete retrieval with:
  - `oidc4vci_complete_deferred_credential` (strict path)
  - `oidc4vci_get_deferred_credential` (legacy compatibility path)
- SDK HTTP error parsing accepts both legacy `{code,message}` and OIDC-style `{error,error_description}` payloads.
