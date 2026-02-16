# Compliance Evidence Package Runbook

This runbook defines how to generate, validate, and retain SOC2 audit evidence.

## Inputs

- Evidence control map: `docs/compliance/soc2-evidence-map.v1.json`
- Workflow evidence fallback: `docs/compliance/workflow-evidence.latest.json`
- Quarterly review record: `docs/compliance/reviews/2026Q1-access-change-review.md`
- Control gap tracker: `docs/compliance/control-gaps-tracker.2026Q1.json`

## Automated Generation

Workflow: `.github/workflows/compliance-evidence-pack.yml`

- Schedule: quarterly (`0 7 1 */3 *`)
- Manual: `workflow_dispatch` with `audit_period_start` and `audit_period_end`
- Retention: evidence artifact retained for 365 days

Generation commands:

```bash
./scripts/compliance/generate_evidence_index.sh \
  docs/compliance/soc2-evidence-map.v1.json \
  artifacts/compliance/evidence-index-<start>_<end>.json \
  artifacts/compliance/evidence-index-<start>_<end>.md
```

Validation command:

```bash
./scripts/compliance/validate_evidence_package.sh \
  artifacts/compliance/evidence-index-<start>_<end>.json \
  docs/compliance/control-gaps-tracker.2026Q1.json \
  docs/compliance/reviews/2026Q1-access-change-review.md
```

## Governance Rules

- Every failing control in the evidence index must map to a gap entry with owner and due date.
- Quarterly review records must include at least two approvals.
- Review completion timestamp must fall within the audit window.
- Control gaps must link to a remediation issue when applicable.
