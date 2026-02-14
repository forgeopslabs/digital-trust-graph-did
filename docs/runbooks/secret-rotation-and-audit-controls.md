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
- Never commit plaintext secret material into git.
- Dual-key overlap required for signing-key rotation.
- Production secret updates require change ticket + peer approval.

## Audit Logging Requirements

- Every secret create/update/delete event must be logged in secret manager.
- Deployment workflow must log who approved each environment promotion.
- Access to production secrets must be restricted to least privilege role.
- Quarterly audit review must sample rotation events and access logs.

## Rotation Procedure (OIDC Signing Key)

1. Generate next signing key in secret manager.
2. Publish `OIDC_NEXT_SIGNING_KEY_MULTIBASE` and activation window.
3. Deploy through staging -> preprod -> prod.
4. Validate token signing and JWKS overlap period.
5. Retire old key only after token TTL grace window expires.
