# Go-Live Cutover Rehearsal and Sign-Off

This runbook operationalizes `M5-01` production cutover rehearsal and go/no-go sign-off.

## Inputs

- Sign-off checklist template:
  - `docs/releases/go-live-signoff.template.json`
- Checklist validator:
  - `scripts/release/validate_go_live_signoff.sh`
- Release promotion workflow:
  - `.github/workflows/release-promotion.yml`
- Core runbooks:
  - `docs/runbooks/release-checklist.md`
  - `docs/runbooks/rollback-playbook.md`
  - `docs/runbooks/polkadot-chain-e2e-validation.md`
  - `docs/runbooks/byoi-cutover-and-migration.md`

## Rehearsal Steps

1. Create release evidence folder:
   - `docs/releases/evidence/<release-id>/`
2. Copy checklist template to release-specific file:
   - `docs/releases/evidence/<release-id>/go-live-signoff.json`
3. Execute full rehearsal:
   - build artifacts
   - run mandatory CI gates
   - deploy to staging and preprod
   - execute rollback simulation, including dual-stack disable and legacy-only fallback checks for OIDC4 cutover
4. Run smoke verification:
   - resolver `healthz`/`readyz`
   - oidc `healthz`/`readyz`
   - vc `healthz`/`readyz`
   - gateway `healthz`/`readyz`
   - DID resolve, DID auth, token exchange, VC issue/verify/revoke
   - OIDC4VP metadata + request-object generation/validation
   - OIDC4VP direct-post/direct-post.jwt response validation
   - OIDC4VCI metadata + token grant + c_nonce rotation
   - OIDC4VCI credential issuance with proof checks
5. Attach evidence references (workflow URLs, logs, screenshots, smoke outputs) in checklist `evidence.artifacts`.
6. Collect owner approvals:
   - release manager
   - security
   - SRE
   - product

## Gate Validation

Validate sign-off file before release promotion:

```bash
./scripts/release/validate_go_live_signoff.sh \
  docs/releases/evidence/<release-id>/go-live-signoff.json
```

Expected behavior:

- Exit `0` only when all required gates are green and all required owners are approved.
- Exit non-zero for any red/invalid gate, missing sign-off, or missing escalation/evidence metadata.

## Promotion Flow

Trigger release promotion only with a validated checklist:

```bash
gh workflow run "Release Promotion" \
  -f image_tag=vX.Y.Z \
  -f go_live_signoff_path=docs/releases/evidence/<release-id>/go-live-signoff.json
```

The workflow blocks deployment by default if checklist validation fails.

## Hard Blocking Criteria

- Any checklist gate not green.
- Rollback simulation not marked green.
- OIDC4 rollback criteria (dual-stack disable + legacy-only fallback) not marked green.
- Missing required owner approvals.
- Missing escalation contact fields.
- Missing evidence folder or artifact references.

## Escalation Path

- Primary on-call (SRE) owns release halt decision.
- Security on-call must approve any exception for security gates.
- Product owner must approve scope/risk tradeoff before any delayed cutover.
- All escalation activity must be captured in release evidence folder.
