#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUTPUT_DIR="${OUTPUT_DIR:-${ROOT_DIR}/artifacts/compatibility}"
REPORT_JSON="${OUTPUT_DIR}/did-compatibility-report.json"
REPORT_MD="${OUTPUT_DIR}/did-compatibility-report.md"
TRACKER_FILE="${ROOT_DIR}/docs/methods/did-nonconformance-tracker.v1.json"
PROFILE_FILE="${ROOT_DIR}/docs/methods/did-dtg-conformance-profile.v1.json"

mkdir -p "$OUTPUT_DIR"
results_tmp="$(mktemp)"
overall_status="pass"

run_check() {
  local name="$1"
  shift
  local log_file_name="${name}.log"
  local log_file="${OUTPUT_DIR}/${log_file_name}"

  set +e
  "$@" >"$log_file" 2>&1
  local rc=$?
  set -e

  local status="pass"
  if [[ $rc -ne 0 ]]; then
    status="fail"
    overall_status="fail"
  fi

  jq -n \
    --arg name "$name" \
    --arg status "$status" \
    --arg logFile "$log_file_name" \
    '{name: $name, status: $status, logFile: $logFile}' >> "$results_tmp"
}

run_check resolver_contract_tests cargo test -p resolver-service contract_ --locked
run_check resolver_representation_tests cargo test -p resolver-service representation_ --locked
run_check resolver_resolution_envelope_tests cargo test -p resolver-service resolution_envelope_ --locked
run_check api_gateway_resolution_envelope_tests cargo test -p api-gateway gateway_proxies_identifier_resolution_and_dereference_envelopes --locked
run_check rust_sdk_interop_tests cargo test -p did-sdk-rust --locked
run_check typescript_sdk_build pnpm --dir sdk/typescript install --frozen-lockfile
run_check typescript_sdk_build_compile pnpm --dir sdk/typescript run build

checks_json="$(jq -s '.' "$results_tmp")"
non_conformances_json="$(jq '.items' "$TRACKER_FILE")"
did_core_baseline="$(jq -r '.didCoreBaseline' "$PROFILE_FILE")"

jq -n \
  --arg generatedAt "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg commitSha "$(git -C "$ROOT_DIR" rev-parse HEAD)" \
  --arg overallStatus "$overall_status" \
  --arg didCoreBaseline "$did_core_baseline" \
  --arg didCoreV11Spec "https://www.w3.org/TR/did-1.1/" \
  --argjson checks "$checks_json" \
  --argjson nonConformances "$non_conformances_json" \
  '{
    generatedAt: $generatedAt,
    commitSha: $commitSha,
    didCoreTargets: {
      baseline: $didCoreBaseline,
      draft: $didCoreV11Spec
    },
    overallStatus: $overallStatus,
    checks: $checks,
    nonConformances: $nonConformances
  }' > "$REPORT_JSON"

{
  echo "# DID Compatibility Report"
  echo
  echo "- Generated At: $(jq -r '.generatedAt' "$REPORT_JSON")"
  echo "- Commit: $(jq -r '.commitSha' "$REPORT_JSON")"
  echo "- Overall: $(jq -r '.overallStatus' "$REPORT_JSON")"
  echo
  echo "## Check Results"
  echo
  echo "| Check | Status | Log |"
  echo "| --- | --- | --- |"
  jq -r '.checks[] | "| \(.name) | \(.status) | `\(.logFile)` |"' "$REPORT_JSON"
  echo
  echo "## Known Non-Conformances"
  echo
  echo "| ID | Status | Owner | Target Version |"
  echo "| --- | --- | --- | --- |"
  jq -r '.nonConformances[] | "| \(.id) | \(.status) | \(.owner) | \(.targetVersion) |"' "$REPORT_JSON"
} > "$REPORT_MD"

if [[ "${PUBLISH_REPORT:-false}" == "true" ]]; then
  mkdir -p "${ROOT_DIR}/docs/methods/reports"
  cp "$REPORT_JSON" "${ROOT_DIR}/docs/methods/reports/compatibility-report.latest.json"
  cp "$REPORT_MD" "${ROOT_DIR}/docs/methods/reports/compatibility-report.latest.md"
fi

rm -f "$results_tmp"

echo "compatibility_report_json=${REPORT_JSON}"
echo "compatibility_report_md=${REPORT_MD}"

if [[ "$overall_status" != "pass" ]]; then
  exit 1
fi
