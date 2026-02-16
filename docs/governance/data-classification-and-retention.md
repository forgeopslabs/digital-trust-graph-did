# Data Classification and Retention Policy

## Data Classes

| Class | Description | Examples | Handling |
| --- | --- | --- | --- |
| Operational | Service telemetry and health events | request metrics, readiness logs | retained for ops/SRE analysis |
| Security | Security decisions and incident evidence | replay denials, abuse decisions, auth failures | restricted access, incident retention policy |
| Identity-Adjacent | DID documents and auth flow state metadata | DID document fields, challenge IDs, auth-code metadata | integrity protected, minimal retention |
| Sensitive Secret Material | Signing keys, private key bytes, secret manager values | OIDC signing key material, issuer private keys | never logged, secret manager only |

## Retention Schedule

| Data Set | Retention | Deletion Mode | Legal Hold |
| --- | --- | --- | --- |
| Metrics and traces | 90 days | automated lifecycle expiration | hold extension allowed |
| Application logs | 30 days | rolling deletion | hold extension allowed |
| Security incident evidence | 365 days minimum | explicit archive + retention policy | mandatory hold for active incidents |
| Auth-state operational records | 7 days | backend TTL + cleanup | hold not applicable to ephemeral auth tokens |
| Release/change artifacts | 180 days | scheduled cleanup | hold extension allowed |

## Redaction Requirements

- Do not emit private key material in logs.
- Do not log raw signature payloads or secret manager values.
- Log identifiers only when necessary (`did`, `challenge_id`, request-id).
- Use structured error codes rather than dumping raw sensitive payloads.

## Ownership and Review Cadence

- Policy owner: Security + SRE
- Review cadence: monthly governance review, quarterly audit checkpoint
- Review artifact: `docs/runbooks/governance-review-checklist.md`
