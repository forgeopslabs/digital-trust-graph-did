#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/reliability/validate_release_reliability_gate.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

SUCCESS_RUNS="${TMP_DIR}/runs-success.json"
cat > "${SUCCESS_RUNS}" <<'EOF'
{
  "workflow_runs": [
    {
      "id": 987654321,
      "conclusion": "success",
      "created_at": "2099-01-01T00:00:00Z"
    }
  ]
}
EOF

SUCCESS_JOBS="${TMP_DIR}/jobs-success.json"
cat > "${SUCCESS_JOBS}" <<'EOF'
{
  "jobs": [
    {"name": "soak-test (staging)", "conclusion": "success"},
    {"name": "soak-test (preprod)", "conclusion": "success"},
    {"name": "chaos-test (staging)", "conclusion": "success"},
    {"name": "chaos-test (preprod)", "conclusion": "success"},
    {"name": "regression-gate (staging)", "conclusion": "success"},
    {"name": "regression-gate (preprod)", "conclusion": "success"},
    {"name": "canary-policy-check (staging)", "conclusion": "success"},
    {"name": "canary-policy-check (preprod)", "conclusion": "success"}
  ]
}
EOF

RELIABILITY_RUNS_STUB_FILE="${SUCCESS_RUNS}" \
RELIABILITY_JOBS_STUB_FILE="${SUCCESS_JOBS}" \
GITHUB_REPOSITORY="example/repo" \
MAX_RELIABILITY_RUN_AGE_HOURS=999999 \
"${SCRIPT}"

MISSING_ENV_JOBS="${TMP_DIR}/jobs-missing-preprod.json"
cat > "${MISSING_ENV_JOBS}" <<'EOF'
{
  "jobs": [
    {"name": "soak-test (staging)", "conclusion": "success"},
    {"name": "chaos-test (staging)", "conclusion": "success"},
    {"name": "regression-gate (staging)", "conclusion": "success"},
    {"name": "canary-policy-check (staging)", "conclusion": "success"}
  ]
}
EOF

if RELIABILITY_RUNS_STUB_FILE="${SUCCESS_RUNS}" \
  RELIABILITY_JOBS_STUB_FILE="${MISSING_ENV_JOBS}" \
  GITHUB_REPOSITORY="example/repo" \
  MAX_RELIABILITY_RUN_AGE_HOURS=999999 \
  "${SCRIPT}" >/dev/null 2>&1; then
  echo "expected release gate validation to fail when preprod coverage is missing" >&2
  exit 1
fi

STALE_RUNS="${TMP_DIR}/runs-stale.json"
cat > "${STALE_RUNS}" <<'EOF'
{
  "workflow_runs": [
    {
      "id": 1234,
      "conclusion": "success",
      "created_at": "2000-01-01T00:00:00Z"
    }
  ]
}
EOF

if RELIABILITY_RUNS_STUB_FILE="${STALE_RUNS}" \
  RELIABILITY_JOBS_STUB_FILE="${SUCCESS_JOBS}" \
  GITHUB_REPOSITORY="example/repo" \
  MAX_RELIABILITY_RUN_AGE_HOURS=24 \
  "${SCRIPT}" >/dev/null 2>&1; then
  echo "expected release gate validation to fail on stale reliability run" >&2
  exit 1
fi

FAIL_RUNS="${TMP_DIR}/runs-failed.json"
cat > "${FAIL_RUNS}" <<'EOF'
{
  "workflow_runs": [
    {
      "id": 2222,
      "conclusion": "failure",
      "created_at": "2099-01-01T00:00:00Z"
    }
  ]
}
EOF

if RELIABILITY_RUNS_STUB_FILE="${FAIL_RUNS}" \
  RELIABILITY_JOBS_STUB_FILE="${SUCCESS_JOBS}" \
  GITHUB_REPOSITORY="example/repo" \
  MAX_RELIABILITY_RUN_AGE_HOURS=999999 \
  "${SCRIPT}" >/dev/null 2>&1; then
  echo "expected release gate validation to fail when latest reliability run failed" >&2
  exit 1
fi

echo "validate_release_reliability_gate tests passed"
