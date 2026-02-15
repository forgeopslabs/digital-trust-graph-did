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
