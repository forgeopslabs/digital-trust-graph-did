# Security Incident Response Runbook

This runbook defines response steps for compromised DID keys and abnormal authentication activity.

For collator/node availability incidents and runtime metadata mismatches, use:
- `docs/runbooks/polkadot-runtime-upgrade-and-operator-response.md`
For class-specific first-response playbooks, use:
- `docs/runbooks/incident-response-playbooks.md`
For legal-hold and deletion controls, use:
- `docs/runbooks/data-deletion-and-legal-hold.md`

## Scope

Applies to:

- `resolver-service`
- `oidc-bridge-service`
- `vc-service`
- API gateway ingress paths for DID/auth/VC operations

## Incident Classes

- `SEV-1`: Confirmed key compromise, active unauthorized state changes, or broad token abuse.
- `SEV-2`: Suspected compromise or concentrated replay/phishing attempts without confirmed takeover.
- `SEV-3`: Abnormal events requiring monitoring and follow-up hardening.

## Detection Signals

Use logs and endpoint behavior to detect:

- repeated `challenge_replayed` or `invalid_signature` in OIDC decisions.
- repeated OIDC4VP submission rejections (`oidc4vp submission rejected`) with binding/replay reasons.
- OIDC4VCI credential issuance rejections (`oidc4vci credential issue rejected`) with proof/nonce mismatches.
- burst `429` responses (`rate_limit_exceeded`) from abuse controls.
- unauthorized/stale version failures on lifecycle mutation endpoints.
- unexpected VC revocation/verification mismatches.

## Immediate Containment

1. Enable stricter temporary rate limits using:
   - `RATE_LIMIT_WINDOW_SECONDS`
   - `RATE_LIMIT_MAX_REQUESTS`
   - prioritize OIDC4 high-risk scopes (`oidc4vp_direct_post*`, `oidc4vci_credential_issue`) first.
2. Isolate affected relying party domains/client IDs if abuse is concentrated.
3. Pause high-risk integrations through gateway policy routing if needed.
4. Preserve evidence:
   - request IDs
   - relevant auth/lifecycle decision logs
   - OIDC4 request-object IDs and transaction IDs
   - credential `jti` / anchor IDs for affected issuance sessions
   - timeline of challenge issuance and verification attempts

## Key Compromise Playbook

1. Confirm compromise indicators with request correlation and key ownership checks.
2. Execute DID containment operation:
   - preferred: `rotate-key`
   - fallback: `deactivate` + controlled recovery
3. Revoke affected VC credentials where issuance key trust is broken.
4. Notify relying parties of compromised DID/key identifiers and remediation timeline.
5. Verify post-containment behavior:
   - compromised key signatures fail
   - replacement key signatures succeed

## Recovery and Validation

1. Restore normal rate-limit thresholds after attack traffic stabilizes.
2. Re-run security regression tests locally/CI (`security-regression` job).
3. Verify readiness endpoints and successful end-to-end auth flow.
   - include OIDC4VP and OIDC4VCI path validation, not only legacy DID-auth.
4. Document root cause, blast radius, and residual risk.

## Communication Checklist

- Internal incident channel update with severity and owner.
- Status update cadence every 30 minutes for `SEV-1`.
- External integrator notice for key or VC trust changes.
- Post-incident report with mitigation backlog items.

## Post-Incident Hardening

- add or tighten allowlists for issuer/schema combinations.
- reduce challenge/token TTL where feasible.
- tune rate limits for high-risk endpoints.
- add regression tests for any newly discovered attack path.

## OIDC4 References

- `docs/architecture/security-threat-model.md`
- `docs/runbooks/abuse-mitigation-policy.md`
- `docs/runbooks/oidc-rp-integration-sample.md`
