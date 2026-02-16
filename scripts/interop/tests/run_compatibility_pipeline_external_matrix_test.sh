#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/interop/run_compatibility_pipeline.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

STUB_CHECKS="${TMP_DIR}/checks.json"
cat > "${STUB_CHECKS}" <<'EOF'
[
  {"name": "resolver_contract_tests", "status": "pass"},
  {"name": "external_interop_matrix_validation", "status": "pass"}
]
EOF

OUTPUT_DIR="${TMP_DIR}/compat"
COMPATIBILITY_CHECKS_STUB_FILE="${STUB_CHECKS}" \
OUTPUT_DIR="${OUTPUT_DIR}" \
"${SCRIPT}"

REPORT_JSON="${OUTPUT_DIR}/did-compatibility-report.json"
REPORT_MD="${OUTPUT_DIR}/did-compatibility-report.md"

test -f "${REPORT_JSON}"
test -f "${REPORT_MD}"

jq -e '.externalInteropMatrix.integrations | length >= 2' "${REPORT_JSON}" >/dev/null
grep -q 'External RP / Wallet Matrix' "${REPORT_MD}"
grep -q 'Node openid-client' "${REPORT_MD}"

echo "run_compatibility_pipeline external matrix tests passed"
