# DID Compatibility Report

- Generated At: 2026-02-14T15:09:07Z
- Commit: 1ee41fbe7f113aff5efb68ce8f03a4677a7f1954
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

## Known Non-Conformances

| ID | Status | Owner | Target Version |
| --- | --- | --- | --- |
| did_v11.representation_profiles | not_implemented | resolver-team | v1.2.0 |
| did_v11.document_metadata_ext | partially_implemented | resolver-team | v1.2.0 |
| did_v11.multikey_material | planned | method-spec-team | v1.3.0 |
