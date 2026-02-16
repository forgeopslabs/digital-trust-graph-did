#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ARTIFACT_DIR="${ARTIFACT_DIR:-${ROOT_DIR}/artifacts/m8-interop}"
LOG_FILE="${ARTIFACT_DIR}/interop-gate.log"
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

if [[ -n "${M8_INTEROP_STUB_RESULTS_FILE:-}" ]]; then
  if [[ ! -f "${M8_INTEROP_STUB_RESULTS_FILE}" ]]; then
    printf 'stub results file not found: %s\n' "${M8_INTEROP_STUB_RESULTS_FILE}" >&2
    exit 1
  fi
  if ! jq -e 'type == "array"' "${M8_INTEROP_STUB_RESULTS_FILE}" >/dev/null 2>&1; then
    printf 'stub results file must be a JSON array: %s\n' "${M8_INTEROP_STUB_RESULTS_FILE}" >&2
    exit 1
  fi

  RESULTS_JSON="$(jq -c '.' "${M8_INTEROP_STUB_RESULTS_FILE}")"
  if jq -e 'any(.[]; .status != "green")' "${M8_INTEROP_STUB_RESULTS_FILE}" >/dev/null 2>&1; then
    FAILED=true
  fi
  RUN_COMMANDS=false
fi

run_gate() {
  local gate_id="$1"
  local command="$2"
  local started_at finished_at status

  started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  {
    printf '\n=== [%s] %s ===\n' "${gate_id}" "${command}"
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
      --arg command "${command}" \
      --arg status "${status}" \
      --arg started_at "${started_at}" \
      --arg finished_at "${finished_at}" \
      '. + [{
        id: $gate_id,
        command: $command,
        status: $status,
        startedAtUtc: $started_at,
        finishedAtUtc: $finished_at
      }]' <<<"${RESULTS_JSON}"
  )"
}

if [[ "${RUN_COMMANDS}" == "true" ]]; then
  run_gate "oidc4vp-request-object-roundtrip" \
    "cargo test -p oidc-bridge-service oidc4vp_request_object_roundtrip_validates_binding_and_prevents_replay --locked"
  run_gate "oidc4vp-direct-post-replay" \
    "cargo test -p oidc-bridge-service oidc4vp_direct_post_response_accepts_valid_and_rejects_replay --locked"
  run_gate "oidc4vci-preauth-token-cnonce" \
    "cargo test -p oidc-bridge-service oidc4vci_pre_authorized_token_exchange_issues_c_nonce_and_rejects_replay --locked"
  run_gate "oidc4vci-credential-issue" \
    "cargo test -p oidc-bridge-service oidc4vci_credential_issue_succeeds_with_valid_proof_and_rotates_nonce --locked"
  run_gate "oidc4-security-regression" \
    "cargo test -p oidc-bridge-service security_oidc4 --locked"
  run_gate "gateway-oidc4-proxy" \
    "cargo test -p api-gateway gateway_proxies_oidc4vp_and_oidc4vci_endpoints --locked"
  run_gate "rust-sdk-oidc4-surface" \
    "cargo test -p did-sdk-rust oidc4vp_and_oidc4vci_endpoints_are_typed --locked"

  if command -v pnpm >/dev/null 2>&1; then
    run_gate "typescript-sdk-oidc4-surface" \
      "pnpm --dir sdk/typescript run test"
  else
    RESULTS_JSON="$(
      jq -c \
        '. + [{
          id: "typescript-sdk-oidc4-surface",
          command: "pnpm --dir sdk/typescript run test",
          status: "skipped",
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
  '{
    generatedAtUtc: $generated_at,
    commitSha: $git_commit,
    failed: $failed,
    gates: $gates
  }' > "${SUMMARY_FILE}"

{
  printf '# M8 OIDC4 Interop Gate Report\n\n'
  printf -- '- Generated: `%s`\n' "${generated_at}"
  printf -- '- Commit: `%s`\n' "${git_commit}"
  printf -- '- Failed: `%s`\n\n' "${FAILED}"
  printf '| Gate | Status |\n'
  printf '| --- | --- |\n'
  jq -r '.gates[] | "| \(.id) | \(.status) |"' "${SUMMARY_FILE}"
} > "${REPORT_FILE}"

printf 'M8 interop artifacts written to %s\n' "${ARTIFACT_DIR}"

if [[ "${FAILED}" == "true" ]]; then
  printf 'M8 interop gate failed\n' >&2
  exit 1
fi

printf 'M8 interop gate passed\n'
