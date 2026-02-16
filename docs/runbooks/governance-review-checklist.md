# Governance Review Checklist

Run this checklist monthly.

## Data Governance Checks

- [ ] Data classification policy reviewed (`docs/governance/data-classification-and-retention.md`)
- [ ] Retention schedule still aligned with legal/security requirements
- [ ] Deletion simulation executed in non-prod
- [ ] Legal-hold process validated with sample hold manifest
- [ ] Log redaction check passed (`scripts/security/check_log_redaction.sh`)
- [ ] Incident runbooks include governance/legal-hold references

## Ownership

- Security owner
- SRE owner
- Data/privacy reviewer
