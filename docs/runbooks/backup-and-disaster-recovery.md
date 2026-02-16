# Backup and Disaster Recovery Runbook

This runbook defines backup, restore, and disaster recovery (DR) procedures for production environments.

## RPO and RTO Targets

| Component | State Type | RPO | RTO | Backup Mechanism |
| --- | --- | --- | --- | --- |
| Runtime chain state | critical | 15 minutes | 60 minutes | chain snapshot export + object storage |
| OIDC auth shared state (Redis) | medium | 5 minutes | 15 minutes | managed Redis snapshot/PITR export |
| Gateway abuse shared counters (Redis) | low | 15 minutes | 30 minutes | managed Redis snapshot/PITR export |
| VC status/revocation state | critical | 15 minutes | 60 minutes | runtime snapshot + verification exports |

## Stateful Components Inventory

- runtime chain data and checkpoints
- OIDC auth-state Redis namespace (`oidc-auth-state:*`)
- gateway abuse-control Redis namespace (`gateway-abuse:*`)
- configuration and key references required for service startup

## Backup Procedure

1. Select backup source paths via `SOURCE_PATHS`.
2. Execute:

```bash
SOURCE_PATHS="data chain/config" BACKUP_ROOT=./artifacts/dr-backups ./scripts/dr/backup_state.sh
```

3. Persist generated backup directory to durable object storage.
4. Record backup artifact URI in release/change record.
5. Export managed Redis backup metadata (snapshot/PITR marker) and store with release evidence.

## Restore Procedure

1. Retrieve backup artifact directory.
2. Execute checksum verification + restore:

```bash
./scripts/dr/restore_state.sh <backup_dir> ./artifacts/dr-restore
```

3. Verify restored files and service startup readiness.

## Automated Restore Drill

- Workflow: `.github/workflows/dr-restore-drill.yml`
- Schedule: weekly (Monday 04:00 UTC)
- Manual trigger: `workflow_dispatch`
- Validation script: `scripts/dr/verify_restore.sh`
- Evidence artifact: `dr-restore-drill-artifacts`

## Integrity Verification

- `backup_state.sh` produces `checksums.txt` for every archive.
- `restore_state.sh` validates checksums before extraction.
- `verify_restore.sh` performs end-to-end digest comparison for restored files.

## Game Day Procedure

1. Simulate storage outage for one state component.
2. Restore from latest verified backup.
3. Measure recovery timeline against RTO.
4. Measure data currency gap against RPO.
5. Capture issues and remediation owners in incident log.

## Release Gate

Production release is blocked unless:

- latest restore drill completed successfully
- drill artifact evidence retained and linked in release record
- unresolved DR remediation items are explicitly risk-accepted
