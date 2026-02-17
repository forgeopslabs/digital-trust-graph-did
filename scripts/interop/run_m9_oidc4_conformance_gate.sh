#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ARTIFACT_DIR="${ARTIFACT_DIR:-${ROOT_DIR}/artifacts/m9-oidc4-conformance}"
LOG_FILE="${ARTIFACT_DIR}/conformance-gate.log"
SUMMARY_FILE="${ARTIFACT_DIR}/summary.json"
REPORT_FILE="${ARTIFACT_DIR}/report.md"
ENV_FILE="${ARTIFACT_DIR}/environment.txt"

mkdir -p "${ARTIFACT_DIR}"
: > "${LOG_FILE}"

require_command() {
  local command_name="$1"
  if ! command -v "${command_name}" >/dev/null 2>&1; then
    printf 'missing required command: %s\n' "${command_name}" >&2
    exit 1
  fi
}

require_command jq
require_command cargo

{
  printf 'generatedAtUtc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf 'gitCommit=%s\n' "$(git -C "${ROOT_DIR}" rev-parse HEAD)"
  printf 'rustc=%s\n' "$(rustc --version)"
  printf 'cargo=%s\n' "$(cargo --version)"
  printf 'node=%s\n' "$(node --version 2>/dev/null || printf 'missing')"
  printf 'pnpm=%s\n' "$(pnpm --version 2>/dev/null || printf 'missing')"
  printf 'jq=%s\n' "$(jq --version)"
} > "${ENV_FILE}"

RESULTS_JSON='[]'
FAILED=false
RUN_COMMANDS=true

STUB_FILE="${OIDC4_CONFORMANCE_STUB_RESULTS_FILE:-${M8_INTEROP_STUB_RESULTS_FILE:-}}"
if [[ -n "${STUB_FILE}" ]]; then
  if [[ ! -f "${STUB_FILE}" ]]; then
    printf 'stub results file not found: %s\n' "${STUB_FILE}" >&2
    exit 1
  fi
  if ! jq -e 'type == "array"' "${STUB_FILE}" >/dev/null 2>&1; then
    printf 'stub results file must be a JSON array: %s\n' "${STUB_FILE}" >&2
    exit 1
  fi

  RESULTS_JSON="$(jq -c '.' "${STUB_FILE}")"
  if jq -e 'any(.[]; .status != "green")' "${STUB_FILE}" >/dev/null 2>&1; then
    FAILED=true
  fi
  RUN_COMMANDS=false
fi

run_gate() {
  local gate_id="$1"
  local category="$2"
  local mode="$3"
  local command="$4"
  local started_at finished_at status

  started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  {
    printf '\n=== [%s] %s | mode=%s | %s ===\n' "${gate_id}" "${category}" "${mode}" "${command}"
    printf 'startedAtUtc=%s\n' "${started_at}"
  } >> "${LOG_FILE}"

  if (cd "${ROOT_DIR}" && bash -lc "${command}") >> "${LOG_FILE}" 2>&1; then
    status="green"
  else
    status="red"
    FAILED=true
  fi

  finished_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  {
    printf 'finishedAtUtc=%s\n' "${finished_at}"
    printf 'status=%s\n' "${status}"
  } >> "${LOG_FILE}"

  RESULTS_JSON="$(
    jq -c \
      --arg gate_id "${gate_id}" \
      --arg category "${category}" \
      --arg mode "${mode}" \
      --arg command "${command}" \
      --arg status "${status}" \
      --arg started_at "${started_at}" \
      --arg finished_at "${finished_at}" \
      '. + [{
        id: $gate_id,
        category: $category,
        mode: $mode,
        command: $command,
        status: $status,
        startedAtUtc: $started_at,
        finishedAtUtc: $finished_at
      }]' <<<"${RESULTS_JSON}"
  )"
}

if [[ "${RUN_COMMANDS}" == "true" ]]; then
  run_gate "oidc4vp-request-object-roundtrip" "oidc4vp-conformance" "final" \
    "cargo test -p oidc-bridge-service oidc4vp_request_object_roundtrip_validates_binding_and_prevents_replay --locked"
  run_gate "oidc4vp-direct-post-form" "oidc4vp-conformance" "final" \
    "cargo test -p oidc-bridge-service oidc4vp_direct_post_form_payload_accepts_standard_transport --locked"
  run_gate "oidc4vp-direct-post-jwt-form" "oidc4vp-conformance" "final" \
    "cargo test -p oidc-bridge-service oidc4vp_direct_post_jwt_form_payload_accepts_standard_transport --locked"
  run_gate "oidc4vp-dcql-request-object" "oidc4vp-conformance" "final" \
    "cargo test -p oidc-bridge-service oidc4vp_request_object_supports_dcql_and_rejects_coexistence_with_presentation_definition --locked"
  run_gate "oidc4vp-dcql-direct-post-mapping" "oidc4vp-conformance" "final" \
    "cargo test -p oidc-bridge-service oidc4vp_direct_post_enforces_dcql_descriptor_mapping --locked"

  run_gate "oidc4vp-redirect-uri-compat-toggle" "oidc4vp-compatibility" "compat" \
    "cargo test -p oidc-bridge-service oidc4vp_request_object_legacy_redirect_uri_compat_can_be_toggled --locked"
  run_gate "oidc4vp-legacy-json-direct-post-disabled" "oidc4vp-compatibility" "compat" \
    "cargo test -p oidc-bridge-service oidc4vp_direct_post_legacy_json_payload_rejected_when_compat_disabled --locked"
  run_gate "oidc4vp-legacy-json-direct-post-jwt-disabled" "oidc4vp-compatibility" "compat" \
    "cargo test -p oidc-bridge-service oidc4vp_direct_post_jwt_legacy_json_payload_rejected_when_compat_disabled --locked"

  run_gate "oidc4vci-preauth-token-cnonce" "oidc4vci-conformance" "final" \
    "cargo test -p oidc-bridge-service oidc4vci_pre_authorized_token_exchange_issues_c_nonce_and_rejects_replay --locked"
  run_gate "oidc4vci-credential-issue-final-contract" "oidc4vci-conformance" "final" \
    "cargo test -p oidc-bridge-service oidc4vci_credential_issue_succeeds_with_final_contract_shape --locked"
  run_gate "oidc4vci-auth-code-authorization-details" "oidc4vci-conformance" "final" \
    "cargo test -p oidc-bridge-service oidc4vci_auth_code_flow_binds_authorization_details_and_enforces_identifier_policy --locked"

  run_gate "oidc4vci-preauth-anonymous-mode" "oidc4vci-compatibility" "compat" \
    "cargo test -p oidc-bridge-service oidc4vci_pre_authorized_token_exchange_supports_anonymous_mode_when_enabled --locked"
  run_gate "oidc4vci-preauth-client-auth-policy" "oidc4vci-compatibility" "compat" \
    "cargo test -p oidc-bridge-service oidc4vci_pre_authorized_token_exchange_enforces_client_id_policy_modes --locked"

  run_gate "oidc4-security-regression" "security" "both" \
    "cargo test -p oidc-bridge-service security_oidc4 --locked"
  run_gate "gateway-oidc4-proxy" "interop-smoke" "both" \
    "cargo test -p api-gateway gateway_proxies_oidc4vp_and_oidc4vci_endpoints --locked"
  run_gate "rust-sdk-oidc4-surface" "interop-smoke" "both" \
    "cargo test -p did-sdk-rust oidc4vp_and_oidc4vci_endpoints_are_typed --locked"

  if command -v pnpm >/dev/null 2>&1; then
    run_gate "typescript-sdk-oidc4-surface" "interop-smoke" "both" \
      "pnpm --dir sdk/typescript run test"
  else
    RESULTS_JSON="$(
      jq -c \
        '. + [{
          id: "typescript-sdk-oidc4-surface",
          category: "interop-smoke",
          mode: "both",
          command: "pnpm --dir sdk/typescript run test",
          status: "red",
          startedAtUtc: null,
          finishedAtUtc: null,
          reason: "pnpm missing"
        }]' <<<"${RESULTS_JSON}"
    )"
    FAILED=true
  fi
fi

generated_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
git_commit="$(git -C "${ROOT_DIR}" rev-parse HEAD)"

jq -n \
  --arg generated_at "${generated_at}" \
  --arg git_commit "${git_commit}" \
  --argjson failed "$( [[ "${FAILED}" == "true" ]] && echo true || echo false )" \
  --argjson gates "${RESULTS_JSON}" \
  '(
    {
      generatedAtUtc: $generated_at,
      commitSha: $git_commit,
      failed: $failed,
      passCriteria: [
        "all oidc4vp-conformance and oidc4vci-conformance gates are green",
        "all compatibility-mode regression gates are green",
        "security and interoperability smoke gates are green"
      ],
      rollbackCriteria: [
        "any final-mode conformance gate is red",
        "any compatibility-mode regression gate is red during migration window",
        "gateway or sdk interoperability smoke gate is red"
      ],
      evidence: {
        summaryFile: "summary.json",
        reportFile: "report.md",
        logFile: "conformance-gate.log",
        environmentFile: "environment.txt"
      },
      gates: $gates
    }
  )' > "${SUMMARY_FILE}"

{
  printf '# M9 OIDC4 Conformance Gate Report\n\n'
  printf -- '- Generated: `%s`\n' "${generated_at}"
  printf -- '- Commit: `%s`\n' "${git_commit}"
  printf -- '- Failed: `%s`\n\n' "${FAILED}"
  printf '## Pass/Fail Criteria\n\n'
  jq -r '.passCriteria[] | "- " + .' "${SUMMARY_FILE}"
  printf '\n## Rollback Criteria\n\n'
  jq -r '.rollbackCriteria[] | "- " + .' "${SUMMARY_FILE}"
  printf '\n## Gate Results\n\n'
  printf '| Gate | Category | Mode | Status |\n'
  printf '| --- | --- | --- | --- |\n'
  jq -r '.gates[] | "| \(.id) | \(.category // "n/a") | \(.mode // "n/a") | \(.status) |"' "${SUMMARY_FILE}"
} > "${REPORT_FILE}"

printf 'M9 OIDC4 conformance artifacts written to %s\n' "${ARTIFACT_DIR}"

if [[ "${FAILED}" == "true" ]]; then
  printf 'M9 OIDC4 conformance gate failed\n' >&2
  exit 1
fi

printf 'M9 OIDC4 conformance gate passed\n'
