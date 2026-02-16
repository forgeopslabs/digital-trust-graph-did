# Data Deletion and Legal Hold Procedure

This runbook defines non-prod tested procedures for retention cleanup and legal-hold exceptions.

## Inputs

- retention period (days)
- target data root
- legal hold manifest file (optional)

## Retention Cleanup (Non-Prod Test)

Use simulation script:

```bash
scripts/governance/simulate_retention_cleanup.sh <data-root> <retention-days> [legal-hold-manifest]
```

Behavior:

- files older than retention window are deleted
- files listed in legal hold manifest are preserved

## Legal Hold Manifest Format

One relative path per line:

```text
security/incidents/incident-2026-03-01/timeline.json
security/incidents/incident-2026-03-01/evidence.log
```

## Procedure

1. Generate cleanup candidate report in non-prod.
2. Apply cleanup simulation.
3. Verify legal-hold files are preserved.
4. Record execution output and approver in release evidence.

## Evidence

- cleanup command + timestamp
- deleted file list
- preserved legal-hold file list
- reviewer sign-off
