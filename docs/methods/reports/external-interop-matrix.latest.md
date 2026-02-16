# External RP / Wallet Interoperability Matrix

- Generated At: 2026-02-16T00:00:00Z
- Overall Status: partial

| Integration | Type | Toolchain | Scenario | Result | Blocking | Remediation |
| --- | --- | --- | --- | --- | --- | --- |
| Rust openidconnect crate | relying_party | `openidconnect 4.0.1` | auth-code exchange + ID token verification | pass | no | n/a |
| OpenSSL Ed25519 wallet signer | wallet_tooling | `OpenSSL 3.x + curl + jq` | DID challenge signature + token exchange | pass | no | n/a |
| Node openid-client | relying_party | `openid-client 6.x` | strict PKCE S256 auth-code flow | fail | yes | `#72` (`auth-team`, `v1.4.0`) |

## Incompatibilities

1. `pkce_s256_not_supported`
   - Description: OIDC bridge authorize/token flow does not yet support PKCE challenge/verifier validation for strict external RP defaults.
   - Tracking Issue: `#72`
   - Owner: `auth-team`
   - Target Version: `v1.4.0`

## Integration Evidence

- `cargo test -p oidc-bridge-service interoperability_openidconnect_rp_can_exchange_and_verify_id_token --locked`
- `scripts/interop/run_polkadot_chain_e2e.sh`
