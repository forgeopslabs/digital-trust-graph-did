#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"

ROTATE_SCRIPT="${ROOT_DIR}/scripts/security/prepare_oidc_signing_key_rotation.sh"
SERVICE_ROTATION_PLAN_SCRIPT="${ROOT_DIR}/scripts/security/plan_service_credential_rotation.sh"
DRILL_SCRIPT="${ROOT_DIR}/scripts/security/run_emergency_key_compromise_drill.sh"
AUDIT_VERIFY_SCRIPT="${ROOT_DIR}/scripts/security/verify_secret_audit_log_coverage.sh"
SCAN_SCRIPT="${ROOT_DIR}/scripts/security/scan_plaintext_secrets.sh"
AUDIT_SAMPLE="${ROOT_DIR}/docs/security/audit-log-samples/secret-audit-log.sample.json"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

ROTATION_OUTPUT="${TMP_DIR}/rotation"
NEXT_KID="dtg-signing-key-2" \
ACTIVATION_UTC="2026-02-20T00:00:00Z" \
PRIMARY_DEACTIVATION_UTC="2026-02-21T00:00:00Z" \
ROTATION_ID="rotation-test-1" \
OUTPUT_DIR="${ROTATION_OUTPUT}" \
"${ROTATE_SCRIPT}"

test -f "${ROTATION_OUTPUT}/oidc-signing-key-rotation-plan.json"
test -f "${ROTATION_OUTPUT}/oidc-signing-key-rotation.env"
jq -e '.nextKid == "dtg-signing-key-2"' "${ROTATION_OUTPUT}/oidc-signing-key-rotation-plan.json" >/dev/null

SERVICE_ROTATION_OUTPUT="${TMP_DIR}/service-rotation"
ROTATION_ID="credential-rotation-test-1" \
OUTPUT_DIR="${SERVICE_ROTATION_OUTPUT}" \
"${SERVICE_ROTATION_PLAN_SCRIPT}"

test -f "${SERVICE_ROTATION_OUTPUT}/service-credential-rotation-plan.json"
jq -e '.workloads | length == 2' "${SERVICE_ROTATION_OUTPUT}/service-credential-rotation-plan.json" >/dev/null

DRILL_OUTPUT="${TMP_DIR}/drill"
INCIDENT_ID="inc-test-1" \
COMPROMISED_KID="dtg-signing-key-1" \
REPLACEMENT_KID="dtg-signing-key-2" \
OUTPUT_DIR="${DRILL_OUTPUT}" \
"${DRILL_SCRIPT}"

test -f "${DRILL_OUTPUT}/emergency-key-compromise-drill.json"
jq -e '.steps | length == 5' "${DRILL_OUTPUT}/emergency-key-compromise-drill.json" >/dev/null

"${AUDIT_VERIFY_SCRIPT}" "${AUDIT_SAMPLE}"

INVALID_AUDIT="${TMP_DIR}/invalid-audit.json"
jq '.events = []' "${AUDIT_SAMPLE}" > "${INVALID_AUDIT}"
if "${AUDIT_VERIFY_SCRIPT}" "${INVALID_AUDIT}" >/dev/null 2>&1; then
  echo "expected invalid audit log check to fail" >&2
  exit 1
fi

SAFE_DIR="${TMP_DIR}/scan-safe"
mkdir -p "${SAFE_DIR}"
printf '%s\n' "hello world" > "${SAFE_DIR}/README.txt"
"${SCAN_SCRIPT}" "${SAFE_DIR}"

UNSAFE_DIR="${TMP_DIR}/scan-unsafe"
mkdir -p "${UNSAFE_DIR}"
printf '%s\n' "token=ghp_1234567890abcdefghijklmnopqrstuvwxyzABCDEF" > "${UNSAFE_DIR}/leak.txt"
if "${SCAN_SCRIPT}" "${UNSAFE_DIR}" >/dev/null 2>&1; then
  echo "expected plaintext scan to fail for unsafe fixture" >&2
  exit 1
fi

echo "security automation tests passed"
