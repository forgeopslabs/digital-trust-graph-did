# DID Compatibility Reporting

This runbook documents interoperability reporting for W3C DID Core compatibility.

## Pipeline

- Workflow: `.github/workflows/w3c-interop-compatibility.yml`
- Script: `scripts/interop/run_compatibility_pipeline.sh`

The pipeline executes resolver/method contract checks plus SDK/toolchain checks and emits:

- `artifacts/compatibility/did-compatibility-report.json`
- `artifacts/compatibility/did-compatibility-report.md`
- external RP/wallet matrix validation from `docs/methods/reports/external-interop-matrix.latest.json`

## Published Report

Latest published report files:

- `docs/methods/reports/compatibility-report.latest.json`
- `docs/methods/reports/compatibility-report.latest.md`
- `docs/methods/reports/external-interop-matrix.latest.json`
- `docs/methods/reports/external-interop-matrix.latest.md`

## Inputs

- method profile: `docs/methods/did-dtg-conformance-profile.v1.json`
- non-conformance tracker: `docs/methods/did-nonconformance-tracker.v1.json`
- v1.1 policy: `docs/methods/did-v1.1-breaking-change-policy.md`
- external interoperability matrix: `docs/methods/reports/external-interop-matrix.latest.json`

## Governance

- known non-conformances must have owner and target version
- external RP/wallet matrix must include at least two integrations, with at least one relying party and one wallet tooling profile
- blocking interoperability gaps must map to remediation issue + owner + target version
- compatibility pipeline must pass for release candidates
- breaking spec deltas require migration + rollback plan before enablement
