# CI Quality Gates and Branch Protection

This runbook defines mandatory CI checks, cache strategy, and branch protection settings.

## CI Workflow

Workflow file: `.github/workflows/ci.yml`

Primary quality gates:

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`

Additional checks:

- matrix `cargo check -p` for service binaries and Rust SDK
- security regression suite (`cargo test -p oidc-bridge-service security_`, `cargo test -p resolver-service security_`)
- did-method contract suite (`cargo test -p resolver-service contract_`)
- external interop matrix governance (`external-interop-matrix-policy`): validates external RP/wallet matrix structure, pass/fail outcomes, and blocking-gap ownership metadata.
- HA state backend suite (`ha-state-backend-redis`): Redis-backed replica correctness and fail-closed outage tests for OIDC auth-state and gateway abuse controls.
- Kubernetes backend policy check (`k8s-prod-backend-policy`): production overlay must use Redis backends and must not include sqlite backend paths.
- Kubernetes hardening policy check (`k8s-security-hardening`): validates rendered manifests against runtime hardening and admission-control requirements, and verifies insecure fixture rejection.
- secret hygiene check (`secret-hygiene`): validates key-rotation automation scripts, audit-log coverage checks, and plaintext secret scanning.
- observability alerting check (`observability-alerting`): validates alert rules and on-call routing policy with rejection tests.
- pentest remediation policy check (`pentest-remediation-policy`): validates external pen-test tracker closure/risk-acceptance requirements.
- data governance policy check (`data-governance-policy`): validates log redaction guardrails and retention/legal-hold procedure tests.
- TypeScript SDK build (`pnpm install`, `pnpm run build` in `sdk/typescript`)
- OIDC4 conformance gate (`m9-oidc4-conformance-gate`): final-mode and compatibility-mode OIDC4VP/OIDC4VCI conformance tests plus interoperability smoke evidence.
- Polkadot chain E2E smoke (`polkadot-chain-e2e`): pinned runtime Wasm build + chain-mode DID lifecycle/auth smoke with artifacts.
- BYOI signer decommission guard (`scripts/interop/assert_no_server_signer.sh`) ensures no runtime config path references `CHAIN_SIGNER_URI`.
- load-test harness artifact refresh is executed manually via `scripts/run_load_tests.sh` before release candidates.
- reliability qualification workflow (`.github/workflows/reliability-gates.yml`) runs staged soak/chaos/regression/canary checks every 12h with 30-day artifact retention and auto-opens remediation issues when a scheduled/dispatch run fails.
- weekly reliability report workflow (`.github/workflows/reliability-weekly-report.yml`) publishes trend + open-regression evidence with retained artifacts.
- compliance evidence workflow (`.github/workflows/compliance-evidence-pack.yml`) generates quarterly SOC2 evidence pack artifacts with 365-day retention.
- DR restore drill workflow (`.github/workflows/dr-restore-drill.yml`) provides weekly recovery evidence.
- Secret rotation/emergency drill workflow (`.github/workflows/secret-rotation-drill.yml`) provides monthly key lifecycle evidence.
- supply-chain workflow (`.github/workflows/security-supply-chain.yml`) provides SCA, SBOM, and attestation artifacts.
- DID compatibility workflow (`.github/workflows/w3c-interop-compatibility.yml`) publishes interoperability reports.

## Required Checks for Protected Branch

Configure these checks as required status checks on `main`/`master`:

- `rust-quality`
- `rust-package-check`
- `security-regression`
- `did-method-contract`
- `external-interop-matrix-policy`
- `ha-state-backend-redis`
- `k8s-prod-backend-policy`
- `k8s-security-hardening`
- `secret-hygiene`
- `observability-alerting`
- `pentest-remediation-policy`
- `data-governance-policy`
- `reliability-governance-policy`
- `compliance-evidence-policy`
- `typescript-sdk-check`
- `m9-oidc4-conformance-gate`
- `polkadot-chain-e2e`

Contract-merge enforcement note:
- `m9-oidc4-conformance-gate` must be configured as a required status check so PRs touching auth/VC contracts cannot merge without conformance pass.

Recommended additional branch protection settings:

- Require pull request before merging.
- Require approvals (minimum 1).
- Dismiss stale approvals on new commits.
- Require branches to be up to date before merging.
- Restrict direct pushes to protected branch.

## Cache Strategy

Rust cache strategy:

- `Swatinem/rust-cache@v2` for target artifacts and Cargo registry/git caches.
- Cache key derived from Cargo manifests and lockfile by the action.
- Goal: reduce repeated compile time while preserving reproducibility.

Node cache strategy:

- `pnpm/action-setup@v4` plus `actions/setup-node@v4` with `cache: pnpm` and lockfile path `sdk/typescript/pnpm-lock.yaml`.
- Goal: stable dependency resolution and faster TypeScript SDK build jobs.

## Failure Triage

1. `rust-quality` fails:
   - Run local checks:
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`
2. `rust-package-check` fails:
   - Run `cargo check -p <package>` for failing matrix package.
3. `security-regression` fails:
   - Run `cargo test -p oidc-bridge-service security_`
   - Run `cargo test -p resolver-service security_`
4. `did-method-contract` fails:
   - Validate `docs/methods/did-dtg-conformance-profile.v1.json` changes.
   - Run `cargo test -p resolver-service contract_`.
5. `typescript-sdk-check` fails:
   - Run `pnpm --dir sdk/typescript install --frozen-lockfile`
   - Run `pnpm --dir sdk/typescript run build`
6. `polkadot-chain-e2e` fails:
   - Run `ARTIFACT_DIR=./artifacts/polkadot-e2e E2E_DEVNET_BACKEND=omni-dev PROFILE=dev ./scripts/interop/run_polkadot_chain_e2e.sh`
   - Inspect `artifacts/polkadot-e2e/report.json` and `artifacts/polkadot-e2e/traces/*.json`.
7. BYOI decommission guard fails:
   - Run `./scripts/interop/assert_no_server_signer.sh`
   - Remove server-signer references from service/workflow runtime paths.
8. `m9-oidc4-conformance-gate` fails:
   - Run `ARTIFACT_DIR=./artifacts/m9-oidc4-conformance ./scripts/interop/run_m9_oidc4_conformance_gate.sh`
   - Inspect `artifacts/m9-oidc4-conformance/summary.json`, `report.md`, and `conformance-gate.log` for failed gate IDs and rollback criteria.

## Updating Required Checks

When adding/removing CI jobs:

1. Update `.github/workflows/ci.yml`.
2. Update this runbook section `Required Checks for Protected Branch`.
3. Update repository branch protection settings to match new job names.
