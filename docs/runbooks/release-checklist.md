# Release Checklist

This checklist covers runtime-compatible service releases and operational readiness checks.

## Pre-Release

0. Runtime and metadata contract readiness
- [ ] If runtime APIs changed, `crates/did-chain-client/metadata/parachain.scale` is regenerated and committed.
- [ ] Metadata refresh command recorded: `./scripts/update_did_chain_metadata.sh <ws-url>`.
- [ ] Runtime upgrade validation runbook reviewed: `docs/runbooks/polkadot-runtime-upgrade-and-operator-response.md`.

1. Code and docs readiness
- [ ] All milestone issues are closed or explicitly deferred.
- [ ] ADR-impacting changes include ADR updates.
- [ ] API and SDK docs reflect behavior changes.

2. Quality gates
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `pnpm --dir sdk/typescript install --frozen-lockfile`
- [ ] `pnpm --dir sdk/typescript run build`

3. Security and performance
- [ ] `security-regression` suite passes.
- [ ] `security-supply-chain` workflow passes (SCA + SBOM + attestation).
- [ ] `secret-hygiene` workflow check passes (plaintext secret guardrail + rotation automation tests).
- [ ] `reliability-gates` workflow passes (soak, chaos, regression, canary policy).
- [ ] `reliability-governance-policy` CI check passes.
- [ ] `m9-oidc4-conformance-gate` workflow passes and artifact bundle (`summary.json`, `report.md`, `conformance-gate.log`, `environment.txt`) is attached to release evidence.
- [ ] Conformance summary confirms all final-mode and compatibility-mode OIDC4 gates are green.
- [ ] Rollback criteria from conformance summary are reviewed and linked in release sign-off evidence.
- [ ] Latest weekly reliability report exists (`docs/runbooks/reliability-weekly/`) and covers at least 4 consecutive cycles.
- [ ] `k8s-security-hardening` workflow check passes.
- [ ] `w3c-interop-compatibility` workflow passes and report published.
- [ ] External RP/wallet interoperability matrix updated (`docs/methods/reports/external-interop-matrix.latest.json`).
- [ ] Blocking external interop gaps (if any) include remediation issue, owner, and target version.
- [ ] Latest load baseline captured (`docs/runbooks/load-test-baseline.latest.json`).
- [ ] SLO/alerting review completed (`docs/runbooks/slo-and-alerting.md`).
- [ ] Latest alert tuning report reviewed (`docs/runbooks/alert-tuning-report-2026Q1.md`).
- [ ] Latest incident tabletop evidence reviewed (`docs/runbooks/incident-tabletop-2026Q1.md`).
- [ ] Latest DR restore drill succeeded (`.github/workflows/dr-restore-drill.yml`).
- [ ] DR evidence linked (`docs/runbooks/backup-and-disaster-recovery.md`).
- [ ] Pen-test tracker reviewed (`docs/security/pentest-remediation-tracker.md`).
- [ ] Pen-test campaign review attached (`docs/security/pentest-report-review-2026Q1.md`).
- [ ] `pentest-remediation-policy` CI check passes.
- [ ] `data-governance-policy` CI check passes.
- [ ] BYOI cutover guard passes (`./scripts/interop/assert_no_server_signer.sh`).
- [ ] Migration plan reviewed (`docs/runbooks/byoi-cutover-and-migration.md`).
- [ ] HA auth/abuse cutover runbook reviewed (`docs/runbooks/ha-auth-abuse-state-cutover.md`).
- [ ] Production manifests use shared HA backends (`OIDC_AUTH_STATE_BACKEND=redis`, `ABUSE_LIMIT_BACKEND=redis`).
- [ ] Runtime secrets include `oidcAuthStateRedisUrl` and `abuseRedisUrl`.
- [ ] Kubernetes hardening controls reviewed (`docs/runbooks/kubernetes-runtime-hardening.md`).
- [ ] Secret rotation runbook reviewed (`docs/runbooks/secret-rotation-and-audit-controls.md`).
- [ ] Emergency key compromise playbook reviewed (`docs/runbooks/emergency-key-compromise-response.md`).
- [ ] Latest secret rotation/emergency drill artifact from `.github/workflows/secret-rotation-drill.yml` is attached.
- [ ] Data governance policies reviewed (`docs/governance/data-classification-and-retention.md` and `docs/runbooks/data-deletion-and-legal-hold.md`).
- [ ] Compliance evidence index refreshed for audit window (`docs/compliance/evidence-index.latest.json`).
- [ ] Quarterly access/change review record present with approvals (`docs/compliance/reviews/`).
- [ ] Residual control gaps tracked with owner and due date (`docs/compliance/control-gaps-tracker.2026Q1.json`).

4. Go-live sign-off gate
- [ ] Release sign-off file created from `docs/releases/go-live-signoff.template.json`.
- [ ] Sign-off file stored under `docs/releases/evidence/<release-id>/go-live-signoff.json`.
- [ ] Checklist validator passes: `./scripts/release/validate_go_live_signoff.sh docs/releases/evidence/<release-id>/go-live-signoff.json`.
- [ ] Rehearsal runbook followed: `docs/runbooks/go-live-cutover-rehearsal.md`.
- [ ] OIDC4 rollback criteria from M9 conformance gate are validated during rehearsal (dual-stack disable + legacy-only fallback) with evidence links in sign-off.

## Release Execution

1. Tag and artifacts
- [ ] Create release tag and changelog entry.
- [ ] Publish artifact references and commit SHA.
- [ ] Trigger `.github/workflows/release-promotion.yml` with release image tag and `go_live_signoff_path`.
- [ ] Verify release workflow reliability gate (`validate-reliability-gates`) passed.
- [ ] Promotion approvals configured for `staging`, `preprod`, and `production`.

2. Service rollout order
- [ ] `resolver-service`
- [ ] `oidc-bridge-service`
- [ ] `vc-service`
- [ ] `api-gateway`

3. Post-deploy verification
- [ ] `GET /healthz` and `GET /readyz` pass for all services.
- [ ] `GET /v1/capabilities` reports expected `migration.stage` and write-flow mode.
- [ ] DID resolution, auth, and VC smoke tests pass.
- [ ] OIDC4VP request-object/direct-post and OIDC4VCI token/credential issuance smoke tests pass.
- [ ] Dashboard/alerts show expected baseline.
- [ ] Kubernetes rollout checks pass (`kubectl rollout status`, HPA/PDB healthy).
- [ ] Chain finalized head is progressing at the configured RPC endpoint.

## Release Completion

- [ ] Issue comments updated with deployed commit/tag.
- [ ] Project board statuses updated to `Done`.
- [ ] Rollback plan confirmed current and on-call aware.
