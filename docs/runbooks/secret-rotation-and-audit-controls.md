# Secret Rotation and Audit Controls

This runbook defines rotation cadence and audit controls for production secrets.

## Secret Classes

- Signing keys (OIDC signing key, DID/VC issuer keys)
- Service credentials (database, secret-store access)
- CI/CD credentials and deployment tokens
- Kubeconfig and cluster credentials

## Rotation Policy

| Secret Type | Rotation Interval | Triggered Rotation |
| --- | --- | --- |
| OIDC signing key (active + next) | 90 days | suspected compromise, role change |
| Service credentials | 60 days | suspected compromise, role change |
| CI/CD tokens | 30 days | pipeline anomaly, contributor offboarding |
| Kube access credentials | 30 days | policy violation, incident response |

## Controls

- Store runtime secrets via `ExternalSecret` + central secret manager.
- Use workload identity federation for secret-store access (short-lived credentials only).
- Never commit plaintext secret material into git.
- Dual-key overlap required for signing-key rotation.
- Production secret updates require change ticket + peer approval.

## Audit Logging Requirements

- Every secret create/update/delete event must be logged in secret manager.
- Deployment workflow must log who approved each environment promotion.
- Access to production secrets must be restricted to least privilege role.
- Quarterly audit review must sample rotation events and access logs.

## Automated Rotation Jobs

- CI guardrail and automation tests:
  - `.github/workflows/ci.yml` job: `secret-hygiene`
- Scheduled/monthly rotation + drill workflow:
  - `.github/workflows/secret-rotation-drill.yml`

Artifacts produced:

- `artifacts/security/rotation/<rotation-id>/oidc-signing-key-rotation-plan.json`
- `artifacts/security/rotation/<rotation-id>/oidc-signing-key-rotation.env`
- `artifacts/security/rotation/<rotation-id>/service-credential-rotation-plan.json`
- `artifacts/security/emergency-drills/<incident-id>/emergency-key-compromise-drill.json`

## Rotation Procedure (OIDC Signing Key with Overlap)

1. Generate next signing key in secret manager.
2. Prepare rotation plan (no plaintext key output):

```bash
NEXT_KID=dtg-signing-key-2 \
ACTIVATION_UTC=2026-03-01T10:00:00Z \
PRIMARY_DEACTIVATION_UTC=2026-03-02T10:00:00Z \
scripts/security/prepare_oidc_signing_key_rotation.sh
```

3. Publish `OIDC_NEXT_SIGNING_KEY_MULTIBASE` in secret manager and deploy through staging -> preprod -> prod.
4. Validate token signing and JWKS overlap period.
5. Retire old key only after token TTL grace window expires.

Service/deployment credential rotation plan:

```bash
scripts/security/plan_service_credential_rotation.sh
```

## Emergency Revoke-and-Rotate Drill

Run drill and capture evidence:

```bash
INCIDENT_ID=incident-20260301 \
COMPROMISED_KID=dtg-signing-key-1 \
REPLACEMENT_KID=dtg-signing-key-2 \
scripts/security/run_emergency_key_compromise_drill.sh
```

Response playbook reference:
- `docs/runbooks/emergency-key-compromise-response.md`

## Audit Coverage Verification

Verify audit log coverage sample (or real export):

```bash
scripts/security/verify_secret_audit_log_coverage.sh \
  docs/security/audit-log-samples/secret-audit-log.sample.json
```

## Plaintext Secret Guardrail

Repository plaintext secret scan:

```bash
scripts/security/scan_plaintext_secrets.sh .
```
