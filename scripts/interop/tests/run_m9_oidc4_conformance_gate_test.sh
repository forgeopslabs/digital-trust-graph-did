#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/interop/run_m9_oidc4_conformance_gate.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

PASS_STUB="${TMP_DIR}/pass.json"
cat > "${PASS_STUB}" <<'JSON'
[
  {
    "id": "oidc4vp-direct-post-form",
    "category": "oidc4vp-conformance",
    "mode": "final",
    "command": "cargo test -p oidc-bridge-service ...",
    "status": "green",
    "startedAtUtc": "2026-02-17T00:00:00Z",
    "finishedAtUtc": "2026-02-17T00:00:05Z"
  },
  {
    "id": "oidc4vci-credential-issue-final-contract",
    "category": "oidc4vci-conformance",
    "mode": "final",
    "command": "cargo test -p oidc-bridge-service ...",
    "status": "green",
    "startedAtUtc": "2026-02-17T00:00:06Z",
    "finishedAtUtc": "2026-02-17T00:00:10Z"
  }
]
JSON

PASS_ARTIFACTS="${TMP_DIR}/pass-artifacts"
ARTIFACT_DIR="${PASS_ARTIFACTS}" \
OIDC4_CONFORMANCE_STUB_RESULTS_FILE="${PASS_STUB}" \
"${SCRIPT}" >/dev/null

test -f "${PASS_ARTIFACTS}/summary.json"
test -f "${PASS_ARTIFACTS}/report.md"
test -f "${PASS_ARTIFACTS}/environment.txt"
test -f "${PASS_ARTIFACTS}/conformance-gate.log"
jq -e '.failed == false' "${PASS_ARTIFACTS}/summary.json" >/dev/null
jq -e '.gates | length == 2' "${PASS_ARTIFACTS}/summary.json" >/dev/null
jq -e '.passCriteria | length >= 3' "${PASS_ARTIFACTS}/summary.json" >/dev/null
jq -e '.rollbackCriteria | length >= 3' "${PASS_ARTIFACTS}/summary.json" >/dev/null

FAIL_STUB="${TMP_DIR}/fail.json"
cat > "${FAIL_STUB}" <<'JSON'
[
  {
    "id": "oidc4vp-direct-post-form",
    "category": "oidc4vp-conformance",
    "mode": "final",
    "command": "cargo test -p oidc-bridge-service ...",
    "status": "red",
    "startedAtUtc": "2026-02-17T00:00:00Z",
    "finishedAtUtc": "2026-02-17T00:00:05Z"
  }
]
JSON

FAIL_ARTIFACTS="${TMP_DIR}/fail-artifacts"
if ARTIFACT_DIR="${FAIL_ARTIFACTS}" \
  OIDC4_CONFORMANCE_STUB_RESULTS_FILE="${FAIL_STUB}" \
  "${SCRIPT}" >/dev/null 2>&1; then
  printf 'expected failure for red stub results\n' >&2
  exit 1
fi

jq -e '.failed == true' "${FAIL_ARTIFACTS}/summary.json" >/dev/null

echo "run_m9_oidc4_conformance_gate tests passed"
