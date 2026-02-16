# Emergency Key Compromise Response

This runbook covers emergency revoke-and-rotate response for OIDC signing-key compromise.

## Trigger Conditions

- suspected or confirmed leakage of active OIDC signing key material
- unauthorized token signatures observed
- secret-store access anomaly impacting signing key references

## Immediate Actions

1. Declare incident and page security on-call.
2. Freeze release promotions until key posture is restored.
3. Revoke compromised key from active signing window.
4. Promote replacement key and verify JWKS publication.
5. Validate token issuance and relying-party verification.

## Drill Command

```bash
INCIDENT_ID=incident-20260301 \
COMPROMISED_KID=dtg-signing-key-1 \
REPLACEMENT_KID=dtg-signing-key-2 \
scripts/security/run_emergency_key_compromise_drill.sh
```

## Evidence Requirements

- incident timeline with UTC timestamps
- compromised and replacement key ids
- JWKS validation result
- approver identities (Security + SRE)
- rollback fallback key id
