# did:dtg Compatibility Profile (DID v1.0 + v1.1 Tracking)

This profile documents current compatibility against W3C DID Core v1.0 and tracked v1.1 deltas.

## Version Targets

- Baseline conformance: DID Core v1.0
- Draft delta tracking: DID Core v1.1 (`https://www.w3.org/TR/did-1.1/`)

## Tracked v1.1 Deltas

| Capability | Status | Tracking ID | Owner | Target |
| --- | --- | --- | --- | --- |
| Representation profile extensions | Not Implemented | `did_v11.representation_profiles` | resolver-team | v1.2.0 |
| Extended DID document metadata handling | Partially Implemented | `did_v11.document_metadata_ext` | resolver-team | v1.2.0 |
| Multikey verification material parity | Planned | `did_v11.multikey_material` | method-spec-team | v1.3.0 |

## Verification Inputs

- `docs/methods/did-dtg-conformance-profile.v1.json`
- `docs/methods/did-dtg-conformance-matrix.v1.md`
- `docs/methods/did-nonconformance-tracker.v1.json`
- `docs/methods/reports/external-interop-matrix.latest.json`
