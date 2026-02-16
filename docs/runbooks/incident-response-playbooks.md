# Incident Response Playbooks

This index provides top incident class playbooks with first-response actions.

## Resolver Outage

Detection:
- `ResolverLatencyP95High` paging alert
- resolver `/readyz` failures

First actions:
1. Confirm resolver pod/service health and chain RPC availability.
2. Shift traffic away from failing pods.
3. If chain RPC is degraded, fail over to backup RPC endpoint.

Validation:
- resolver `/readyz` stable
- DID resolve success baseline restored

## Auth Degradation

Detection:
- `OidcAuthSuccessRateLow`
- elevated `/did/verify` failures
- elevated `/oidc4vp/response/*` or `/oidc4vci/credentials` failures

First actions:
1. Check auth-state backend health (`authStateBackend`, store errors).
2. Validate resolver dependency and DID snapshot consistency.
3. Enable stricter abuse profile if attack traffic suspected.

Validation:
- legacy and OIDC4 conversion paths return to baseline (`challenge -> verify -> token`, `request-object -> direct-post`, `offer -> token -> credentials`)

## Token Signing Failure

Detection:
- spike in `OidcSignatureFailuresSpike`
- relying party token verification failures

First actions:
1. Verify active signing key window configuration.
2. Trigger emergency key compromise response runbook if needed.
3. Validate JWKS endpoint key set and key activation windows.

Validation:
- token issuance succeeds
- RP verification succeeds with active key

## Abuse Spike

Detection:
- `AbuseRejectionsSpike` and `GatewayRateLimitSaturation`

First actions:
1. Move `ABUSE_LOCKDOWN_PROFILE` from `normal` to `strict`/`lockdown`.
2. Isolate high-risk `client_id`/DID domains when concentrated.
3. Preserve request-id evidence and abuse decision logs.

Validation:
- traffic stabilizes and rate-limit rejection ratio normalizes

## References

- `docs/runbooks/security-incident-response.md`
- `docs/runbooks/abuse-mitigation-policy.md`
- `docs/runbooks/emergency-key-compromise-response.md`
