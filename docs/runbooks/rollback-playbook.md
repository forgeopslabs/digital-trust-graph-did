# Rollback Playbook

This playbook covers rollback for runtime-coupled API services.
Detailed runtime/node incident response is documented in `docs/runbooks/polkadot-runtime-upgrade-and-operator-response.md`.

## Trigger Conditions

Initiate rollback when any of the following hold for >10 minutes:

- SLO breach with no mitigation path.
- sustained 5xx increase on gateway or upstream services.
- security regression after release.
- unresolved auth/VC verification failures in production traffic.

## Rollback Strategy

### Service Rollback (Preferred First Action)

1. Identify last known good release tag.
2. Roll back services in reverse deployment order:
- `api-gateway`
- `vc-service`
- `oidc-bridge-service`
- `resolver-service`
3. Confirm readiness and smoke tests.
4. Monitor dashboard recovery for 30 minutes.

### Runtime/Data-Plane Rollback

If runtime behavior or chain-facing compatibility is impacted:

1. Freeze new high-risk operations (auth/VC mutation endpoints if possible).
2. Revert to last compatible runtime/service contract set.
3. Restore matching pinned metadata artifact (`crates/did-chain-client/metadata/parachain.scale`) from the same release/tag.
4. Restart chain-mode services with restored metadata.
5. Re-run resolver and auth parity checks.
6. Validate DID lifecycle and VC verification on representative records.

### Collator/Node Failure Rollback Path

When service impact is caused by collator/node instability:

1. Restart affected node profile and verify finalized-head progression.
2. Keep write paths frozen until chain finality normalizes.
3. If instability persists, roll back to stable node/runtime profile.
4. Escalate with node logs and finalized-head evidence.

## Verification Checklist

- [ ] `GET /healthz` and `GET /readyz` healthy after rollback.
- [ ] DID resolution works for existing records.
- [ ] DID-auth challenge/verify works end-to-end.
- [ ] VC verify and revocation status checks behave as expected.
- [ ] Alert volume returns to baseline.
- [ ] Finalized chain head progresses after rollback.

## Communication

1. Announce rollback start with reason and expected impact.
2. Post 15-minute status updates until stabilized.
3. Publish final summary with root cause, impact window, and follow-up actions.

## Follow-Up Actions

- Create hotfix issue(s) and assign owner.
- Add regression tests for rollback trigger failure mode.
- Update release checklist or alert thresholds if process gaps were found.
