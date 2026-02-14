# Contributor Onboarding

This onboarding guide enables a new contributor to become productive without tribal knowledge.

## 1. Read the Architecture Baseline

Read in this order:

1. `README.md`
2. `docs/architecture/overview.md`
3. `docs/architecture/did-lifecycle.md`
4. `docs/architecture/security-threat-model.md`
5. ADRs in `docs/adr/`

## 2. Set Up Local Environment

1. Verify toolchain
- Rust stable toolchain
- `pnpm` (for TypeScript SDK)
- `gh` CLI (for project workflow)

2. Build and test

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
pnpm --dir sdk/typescript install --frozen-lockfile
pnpm --dir sdk/typescript run build
```

3. Optional chain bootstrap

```bash
./scripts/bootstrap_parachain_template.sh
./scripts/run_local_devnet.sh start dev
```

4. Optional CI-equivalent Polkadot E2E smoke

```bash
ARTIFACT_DIR=./artifacts/polkadot-e2e \
E2E_DEVNET_BACKEND=omni-dev \
PROFILE=dev \
./scripts/interop/run_polkadot_chain_e2e.sh
```

## 3. Understand Delivery Flow

1. Pick/confirm issue in GitHub Project (`M0`-`M3`).
2. Implement code + tests + docs in one coherent change.
3. Validate locally against CI-equivalent checks.
4. Update issue and project status.
5. Merge and confirm runbook/docs are current.

## 4. Testing Expectations

- Unit/integration tests for feature behavior.
- Security regression tests for auth/lifecycle changes.
- Load baseline refresh for performance-sensitive changes.
- No merge with failing quality gates.

## 5. Operational Awareness

Contributors touching production-sensitive areas must read:

- `docs/runbooks/slo-and-alerting.md`
- `docs/runbooks/abuse-mitigation-policy.md`
- `docs/runbooks/security-incident-response.md`
- `docs/runbooks/release-checklist.md`
- `docs/runbooks/rollback-playbook.md`

## 6. First Contribution Checklist

- [ ] linked issue and milestone confirmed.
- [ ] tests updated and passing.
- [ ] docs/runbooks updated for behavior changes.
- [ ] project board status updated.
- [ ] release/rollback impact noted in PR description.
