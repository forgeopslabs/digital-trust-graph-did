# Release Evidence

This folder stores release rehearsal and go-live sign-off evidence used by `M5-01`.

## Required Assets Per Release

Create a release-specific evidence folder:

- `docs/releases/evidence/<release-id>/`

Store at minimum:

1. Signed go-live checklist JSON (copy of `go-live-signoff.template.json` with real values).
2. CI workflow evidence links:
   - `ci.yml` run URL
   - `release-promotion.yml` run URL
   - `reliability-gates.yml` run URL
   - `reliability-weekly-report.yml` run URL
   - `compliance-evidence-pack.yml` run URL
3. Service health/readiness and smoke evidence:
   - `healthz`/`readyz` outputs
   - DID resolve/auth/token/VC smoke outputs
4. Rollback rehearsal evidence:
   - rollout/rollback commands
   - timestamps
   - outcome

## Gate Enforcement

Release promotion is blocked unless checklist validation succeeds:

- validator script: `scripts/release/validate_go_live_signoff.sh`
- workflow gate: `.github/workflows/release-promotion.yml`

Checklist schema template:

- `docs/releases/go-live-signoff.template.json`
