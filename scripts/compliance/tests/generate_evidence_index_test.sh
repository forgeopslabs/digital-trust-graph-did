#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/compliance/generate_evidence_index.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

EVIDENCE_FILE="${TMP_DIR}/evidence.txt"
printf 'ok\n' > "${EVIDENCE_FILE}"

MAP_FILE="${TMP_DIR}/map.json"
cat > "${MAP_FILE}" <<EOF
{
  "framework": "SOC2",
  "version": "1.0.0",
  "controls": [
    {
      "id": "CC6.1",
      "objective": "test",
      "owner": "owner-a",
      "requiredEvidence": [
        {
          "id": "file-evidence",
          "type": "file",
          "path": "${EVIDENCE_FILE}",
          "capturedAt": "2026-02-15T00:00:00Z",
          "description": "file"
        },
        {
          "id": "workflow-evidence",
          "type": "workflow_run",
          "workflowFile": "ci.yml",
          "description": "workflow"
        }
      ]
    }
  ]
}
EOF

WORKFLOW_STUB_PASS="${TMP_DIR}/workflow-pass.json"
cat > "${WORKFLOW_STUB_PASS}" <<'EOF'
{
  "workflows": [
    {
      "workflowFile": "ci.yml",
      "createdAt": "2026-02-16T09:00:00Z",
      "conclusion": "success",
      "url": "https://example/workflow/1"
    }
  ]
}
EOF

OUTPUT_JSON="${TMP_DIR}/index-pass.json"
OUTPUT_MD="${TMP_DIR}/index-pass.md"
AUDIT_PERIOD_START=2026-01-01 \
AUDIT_PERIOD_END=2026-03-31 \
WORKFLOW_RUNS_STUB_FILE="${WORKFLOW_STUB_PASS}" \
"${SCRIPT}" "${MAP_FILE}" "${OUTPUT_JSON}" "${OUTPUT_MD}"

jq -e '.overallStatus == "pass"' "${OUTPUT_JSON}" >/dev/null
grep -q 'Overall Status: pass' "${OUTPUT_MD}"

WORKFLOW_STUB_FAIL="${TMP_DIR}/workflow-fail.json"
cat > "${WORKFLOW_STUB_FAIL}" <<'EOF'
{
  "workflows": [
    {
      "workflowFile": "ci.yml",
      "createdAt": "2025-12-15T09:00:00Z",
      "conclusion": "success",
      "url": "https://example/workflow/2"
    }
  ]
}
EOF

OUTPUT_FAIL_JSON="${TMP_DIR}/index-fail.json"
OUTPUT_FAIL_MD="${TMP_DIR}/index-fail.md"
AUDIT_PERIOD_START=2026-01-01 \
AUDIT_PERIOD_END=2026-03-31 \
WORKFLOW_RUNS_STUB_FILE="${WORKFLOW_STUB_FAIL}" \
"${SCRIPT}" "${MAP_FILE}" "${OUTPUT_FAIL_JSON}" "${OUTPUT_FAIL_MD}"

jq -e '.overallStatus == "fail"' "${OUTPUT_FAIL_JSON}" >/dev/null
grep -q 'workflow run is outside audit window' "${OUTPUT_FAIL_MD}"

echo "generate_evidence_index tests passed"
