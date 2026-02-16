#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/reliability/evaluate_canary_live.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

PASS_STUB="${TMP_DIR}/pass.json"
cat > "${PASS_STUB}" <<'EOF'
{
  "error_rate": 0.002,
  "latency_p95_ms": 120,
  "rate_limit_ratio": 0.01
}
EOF

PROMETHEUS_QUERY_STUB_FILE="${PASS_STUB}" "${SCRIPT}"

FAIL_STUB="${TMP_DIR}/fail.json"
cat > "${FAIL_STUB}" <<'EOF'
{
  "error_rate": 0.03,
  "latency_p95_ms": 120,
  "rate_limit_ratio": 0.01
}
EOF

if PROMETHEUS_QUERY_STUB_FILE="${FAIL_STUB}" "${SCRIPT}" >/dev/null 2>&1; then
  echo "expected failing canary stub to fail policy check" >&2
  exit 1
fi

NON_NUMERIC_STUB="${TMP_DIR}/non-numeric.json"
cat > "${NON_NUMERIC_STUB}" <<'EOF'
{
  "error_rate": "not-a-number",
  "latency_p95_ms": 120,
  "rate_limit_ratio": 0.01
}
EOF

if PROMETHEUS_QUERY_STUB_FILE="${NON_NUMERIC_STUB}" "${SCRIPT}" >/dev/null 2>&1; then
  echo "expected non-numeric canary metrics to fail validation" >&2
  exit 1
fi

echo "evaluate_canary_live tests passed"
