#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/compliance/validate_evidence_package.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

INDEX_PASS="${TMP_DIR}/index-pass.json"
cat > "${INDEX_PASS}" <<'EOF'
{
  "framework": "SOC2",
  "version": "1.0.0",
  "generatedAt": "2026-02-16T10:00:00Z",
  "auditWindow": {
    "start": "2026-01-01",
    "end": "2026-03-31"
  },
  "overallStatus": "pass",
  "controls": [
    {
      "id": "CC6.1",
      "status": "pass",
      "evidence": []
    }
  ]
}
EOF

GAPS_PASS="${TMP_DIR}/gaps-pass.json"
cat > "${GAPS_PASS}" <<'EOF'
{
  "auditPeriod": "2026-Q1",
  "items": [
    {
      "id": "gap-1",
      "controlId": "CC8.1",
      "owner": "auth-team",
      "dueDate": "2026-04-30",
      "status": "open"
    }
  ]
}
EOF

REVIEW_PASS="${TMP_DIR}/review-pass.md"
cat > "${REVIEW_PASS}" <<'EOF'
# Review
- Review Completed At: 2026-02-16T08:00:00Z
- Approved by: owner-a (2026-02-16)
- Approved by: owner-b (2026-02-16)
EOF

"${SCRIPT}" "${INDEX_PASS}" "${GAPS_PASS}" "${REVIEW_PASS}"

INDEX_FAIL="${TMP_DIR}/index-fail.json"
cat > "${INDEX_FAIL}" <<'EOF'
{
  "framework": "SOC2",
  "version": "1.0.0",
  "generatedAt": "2026-02-16T10:00:00Z",
  "auditWindow": {
    "start": "2026-01-01",
    "end": "2026-03-31"
  },
  "overallStatus": "fail",
  "controls": [
    {
      "id": "CC7.3",
      "status": "fail",
      "evidence": []
    }
  ]
}
EOF

if "${SCRIPT}" "${INDEX_FAIL}" "${GAPS_PASS}" "${REVIEW_PASS}" >/dev/null 2>&1; then
  echo "expected validation to fail when failing controls are not tracked in gap register" >&2
  exit 1
fi

echo "validate_evidence_package tests passed"
