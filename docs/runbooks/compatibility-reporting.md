# DID Compatibility Reporting

This runbook documents interoperability reporting for W3C DID Core compatibility.

## Pipeline

- Workflow: `.github/workflows/w3c-interop-compatibility.yml`
- Script: `scripts/interop/run_compatibility_pipeline.sh`

The pipeline executes resolver/method contract checks plus SDK/toolchain checks and emits:

- `artifacts/compatibility/did-compatibility-report.json`
- `artifacts/compatibility/did-compatibility-report.md`

## Published Report

Latest published report files:

- `docs/methods/reports/compatibility-report.latest.json`
- `docs/methods/reports/compatibility-report.latest.md`

## Inputs

- method profile: `docs/methods/did-dtg-conformance-profile.v1.json`
- non-conformance tracker: `docs/methods/did-nonconformance-tracker.v1.json`
- v1.1 policy: `docs/methods/did-v1.1-breaking-change-policy.md`

## Governance

- known non-conformances must have owner and target version
- compatibility pipeline must pass for release candidates
- breaking spec deltas require migration + rollback plan before enablement
