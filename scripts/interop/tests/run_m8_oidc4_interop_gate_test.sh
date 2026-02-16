#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/interop/run_m8_oidc4_interop_gate.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

PASS_STUB="${TMP_DIR}/pass.json"
cat > "${PASS_STUB}" <<'EOF'
[
  {
    "id": "oidc4vp-request-object-roundtrip",
    "command": "cargo test -p oidc-bridge-service ...",
    "status": "green",
    "startedAtUtc": "2026-02-16T00:00:00Z",
    "finishedAtUtc": "2026-02-16T00:00:05Z"
  },
  {
    "id": "oidc4vci-credential-issue",
    "command": "cargo test -p oidc-bridge-service ...",
    "status": "green",
    "startedAtUtc": "2026-02-16T00:00:06Z",
    "finishedAtUtc": "2026-02-16T00:00:10Z"
  }
]
EOF

PASS_ARTIFACTS="${TMP_DIR}/pass-artifacts"
ARTIFACT_DIR="${PASS_ARTIFACTS}" \
M8_INTEROP_STUB_RESULTS_FILE="${PASS_STUB}" \
"${SCRIPT}" >/dev/null

test -f "${PASS_ARTIFACTS}/summary.json"
test -f "${PASS_ARTIFACTS}/report.md"
test -f "${PASS_ARTIFACTS}/environment.txt"
test -f "${PASS_ARTIFACTS}/interop-gate.log"
jq -e '.failed == false' "${PASS_ARTIFACTS}/summary.json" >/dev/null
jq -e '.gates | length == 2' "${PASS_ARTIFACTS}/summary.json" >/dev/null

FAIL_STUB="${TMP_DIR}/fail.json"
cat > "${FAIL_STUB}" <<'EOF'
[
  {
    "id": "oidc4vp-request-object-roundtrip",
    "command": "cargo test -p oidc-bridge-service ...",
    "status": "red",
    "startedAtUtc": "2026-02-16T00:00:00Z",
    "finishedAtUtc": "2026-02-16T00:00:05Z"
  }
]
EOF

FAIL_ARTIFACTS="${TMP_DIR}/fail-artifacts"
if ARTIFACT_DIR="${FAIL_ARTIFACTS}" \
  M8_INTEROP_STUB_RESULTS_FILE="${FAIL_STUB}" \
  "${SCRIPT}" >/dev/null 2>&1; then
  printf 'expected failure for red stub results\n' >&2
  exit 1
fi

jq -e '.failed == true' "${FAIL_ARTIFACTS}/summary.json" >/dev/null

echo "run_m8_oidc4_interop_gate tests passed"
