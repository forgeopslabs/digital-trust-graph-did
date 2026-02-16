# SOC2 Control Matrix (Audit Preparation)

This matrix maps implemented controls to SOC2 Trust Services Criteria (security-focused baseline).

| SOC2 Reference | Control Objective | Implementation Artifact | Evidence |
| --- | --- | --- | --- |
| CC6.1 | Logical access restricted by role | Kubernetes service accounts, environment approvals in release workflows | `.github/workflows/release-promotion.yml` logs |
| CC6.6 | Change management authorization | staged promotion with approval gates | deployment run approvals + release checklist |
| CC7.1 | Detect anomalies/events | alert rules for replay, signature failures, 429 saturation | `ops/alerting/digital-trust-graph-alert-rules.yaml` |
| CC7.2 | Monitor vulnerabilities | scheduled `cargo audit` pipeline | `security-supply-chain` workflow artifacts |
| CC7.3 | Respond to incidents | security incident runbook + DR runbook | incident tickets and drill artifacts |
| CC8.1 | Change control evidence | CI quality gates and signed provenance | CI logs + attestations |
| CC8.2 | Secure build pipeline | SBOM generation + provenance attestation | `artifacts/security/sbom.spdx.json` + attest artifact |
| A1.2 (availability) | Recovery capability validated | scheduled restore drill workflow | `dr-restore-drill-artifacts` |

Evidence package sources:

- Control map: `docs/compliance/soc2-evidence-map.v1.json`
- Latest index: `docs/compliance/evidence-index.latest.json`
- Latest summary: `docs/compliance/evidence-index.latest.md`

## Gap Tracking

Document open control gaps with owner and target date in:

- `docs/compliance/control-gaps-tracker.2026Q1.json`
- linked remediation issues for each open control gap
