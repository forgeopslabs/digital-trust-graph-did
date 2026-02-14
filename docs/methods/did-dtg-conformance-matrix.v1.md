# did:dtg Conformance Matrix

- Matrix version: `1.0.0`
- Method spec: `docs/methods/did-dtg-method-spec.v1.md`

| Requirement | Statement | Implementation Evidence | Test Evidence |
|---|---|---|---|
| `DTG-REQ-001` | valid `did:dtg` syntax only | `crates/did-core/src/lib.rs` (`validate_did`) | `services/resolver-service/src/main.rs` invalid DID tests |
| `DTG-REQ-002` | lifecycle operations implemented | `crates/did-runtime/src/lib.rs` dispatch handlers | runtime lifecycle tests (`did_runtime` suite) |
| `DTG-REQ-003` | DID Core relationship fields supported | `crates/did-core/src/lib.rs` document model + patch model | `did_core` tests for create/update/recover |
| `DTG-REQ-004` | one-or-many controllers with set semantics | `crates/did-core/src/lib.rs` normalization logic | `did_core` deterministic ordering test |
| `DTG-REQ-005` | invalid references rejected with stable taxonomy | `crates/did-core/src/lib.rs` relationship validation | `did_core` invalid-reference tests |
| `DTG-REQ-006` | DID resolution envelope endpoint | `services/resolver-service/src/main.rs` `/v1/identifiers/{did}` | resolver integration tests (`resolution_envelope_*`) |
| `DTG-REQ-007` | DID URL dereferencing for fragment targets | `services/resolver-service/src/main.rs` `/v1/dereference` | resolver integration tests (`*_dereference_*`) |
| `DTG-REQ-008` | representation negotiation support | `services/resolver-service/src/main.rs` accept negotiation | resolver representation tests |
| `DTG-REQ-009` | stable error mapping | `services/resolver-service/src/main.rs` error envelopes | resolver error mapping tests |
| `DTG-REQ-010` | additive `/v1` compatibility | `crates/did-api-types/src/lib.rs` defaults | api-type + resolver legacy tests |
| `DTG-REQ-011` | legacy record default-empty migration behavior | `serde(default)` DID model fields | `did_api_types` legacy document deserialization tests |
| `DTG-REQ-012` | CI conformance gate tied to method profile | `.github/workflows/ci.yml` contract job | `resolver-service` `contract_` tests |

## Conformance Gate

Machine-readable conformance profile:
- `docs/methods/did-dtg-conformance-profile.v1.json`

Contract tests:
- `services/resolver-service/src/main.rs` tests prefixed with `contract_`

CI execution:
- `.github/workflows/ci.yml` job `did-method-contract`
