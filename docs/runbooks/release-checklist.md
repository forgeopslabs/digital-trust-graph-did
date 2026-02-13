# Release Checklist

This checklist covers runtime-compatible service releases and operational readiness checks.

## Pre-Release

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
- [ ] Latest load baseline captured (`docs/runbooks/load-test-baseline.latest.json`).
- [ ] SLO/alerting review completed (`docs/runbooks/slo-and-alerting.md`).

## Release Execution

1. Tag and artifacts
- [ ] Create release tag and changelog entry.
- [ ] Publish artifact references and commit SHA.

2. Service rollout order
- [ ] `resolver-service`
- [ ] `oidc-bridge-service`
- [ ] `vc-service`
- [ ] `api-gateway`

3. Post-deploy verification
- [ ] `GET /healthz` and `GET /readyz` pass for all services.
- [ ] DID resolution, auth, and VC smoke tests pass.
- [ ] Dashboard/alerts show expected baseline.

## Release Completion

- [ ] Issue comments updated with deployed commit/tag.
- [ ] Project board statuses updated to `Done`.
- [ ] Rollback plan confirmed current and on-call aware.
