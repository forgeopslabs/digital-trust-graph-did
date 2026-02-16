# DID Compatibility Report

- Generated At: 2026-02-16T00:00:00Z
- Commit: b579f1fc9f9c9d5e6f473b2f2fd67bb0f0f9f4f3
- Overall: pass

## Check Results

| Check | Status | Log |
| --- | --- | --- |
| resolver_contract_tests | pass | `resolver_contract_tests.log` |
| resolver_representation_tests | pass | `resolver_representation_tests.log` |
| resolver_resolution_envelope_tests | pass | `resolver_resolution_envelope_tests.log` |
| api_gateway_resolution_envelope_tests | pass | `api_gateway_resolution_envelope_tests.log` |
| rust_sdk_interop_tests | pass | `rust_sdk_interop_tests.log` |
| typescript_sdk_build | pass | `typescript_sdk_build.log` |
| typescript_sdk_build_compile | pass | `typescript_sdk_build_compile.log` |
| external_interop_matrix_validation | pass | `external_interop_matrix_validation.log` |

## Known Non-Conformances

| ID | Status | Owner | Target Version |
| --- | --- | --- | --- |
| did_v11.representation_profiles | not_implemented | resolver-team | v1.2.0 |
| did_v11.document_metadata_ext | partially_implemented | resolver-team | v1.2.0 |
| did_v11.multikey_material | planned | method-spec-team | v1.3.0 |

## External RP / Wallet Matrix

| Integration | Type | Result | Blocking | Owner | Target Version | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Rust openidconnect crate | relying_party | pass | false | n/a | n/a | `cargo test -p oidc-bridge-service interoperability_openidconnect_rp_can_exchange_and_verify_id_token --locked` |
| OpenSSL Ed25519 wallet signer | wallet_tooling | pass | false | n/a | n/a | `scripts/interop/run_polkadot_chain_e2e.sh` |
| Node openid-client | relying_party | fail | true | auth-team | v1.4.0 | `docs/runbooks/oidc-rp-integration-sample.md` |
