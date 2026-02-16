#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/interop/validate_external_interop_matrix.sh"

"${SCRIPT}" "${ROOT_DIR}/docs/methods/reports/external-interop-matrix.latest.json"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

INVALID_MATRIX="${TMP_DIR}/invalid-matrix.json"
cat > "${INVALID_MATRIX}" <<'EOF'
{
  "generatedAt": "2026-02-16T00:00:00Z",
  "overallStatus": "fail",
  "integrations": [
    {
      "id": "rp.one",
      "type": "relying_party",
      "result": "pass"
    },
    {
      "id": "wallet.one",
      "type": "wallet_tooling",
      "result": "fail",
      "blocking": true,
      "remediation": {
        "owner": "auth-team"
      }
    }
  ]
}
EOF

if "${SCRIPT}" "${INVALID_MATRIX}" >/dev/null 2>&1; then
  echo "expected invalid interop matrix fixture to fail validation" >&2
  exit 1
fi

echo "validate_external_interop_matrix tests passed"
