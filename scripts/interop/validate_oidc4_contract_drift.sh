#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

RUNBOOK_FILE="${ROOT_DIR}/docs/runbooks/oidc-rp-integration-sample.md"
BRIDGE_FILE="${ROOT_DIR}/services/oidc-bridge-service/src/main.rs"
GATEWAY_FILE="${ROOT_DIR}/services/api-gateway/src/main.rs"
RUST_SDK_FILE="${ROOT_DIR}/sdk/rust/src/lib.rs"
TS_SDK_FILE="${ROOT_DIR}/sdk/typescript/src/index.ts"
TS_SDK_TEST_FILE="${ROOT_DIR}/sdk/typescript/tests/oidc4-endpoints.test.mjs"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --runbook)
      RUNBOOK_FILE="$2"
      shift 2
      ;;
    --bridge)
      BRIDGE_FILE="$2"
      shift 2
      ;;
    --gateway)
      GATEWAY_FILE="$2"
      shift 2
      ;;
    --rust-sdk)
      RUST_SDK_FILE="$2"
      shift 2
      ;;
    --ts-sdk)
      TS_SDK_FILE="$2"
      shift 2
      ;;
    --ts-sdk-test)
      TS_SDK_TEST_FILE="$2"
      shift 2
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

failures=0

record_failure() {
  echo "ERROR: $1" >&2
  failures=$((failures + 1))
}

require_file() {
  local path="$1"
  if [[ ! -f "${path}" ]]; then
    record_failure "required file not found: ${path}"
  fi
}

contains_literal() {
  local path="$1"
  local needle="$2"
  local label="$3"
  if [[ -f "${path}" ]] && ! grep -Fq -- "${needle}" "${path}"; then
    record_failure "${label} (missing '${needle}' in ${path})"
  fi
}

contains_any_literal() {
  local path="$1"
  local first="$2"
  local second="$3"
  local label="$4"
  if [[ -f "${path}" ]] && ! grep -Fq -- "${first}" "${path}" && ! grep -Fq -- "${second}" "${path}"; then
    record_failure "${label} (missing '${first}'/'${second}' in ${path})"
  fi
}

require_file "${RUNBOOK_FILE}"
require_file "${BRIDGE_FILE}"
require_file "${GATEWAY_FILE}"
require_file "${RUST_SDK_FILE}"
require_file "${TS_SDK_FILE}"
require_file "${TS_SDK_TEST_FILE}"

oidc_endpoints=(
  "/oidc4vp/metadata"
  "/oidc4vp/request-object"
  "/oidc4vp/request-object/validate"
  "/oidc4vp/response/direct-post"
  "/oidc4vp/response/direct-post.jwt"
  "/oidc4vci/metadata"
  "/oidc4vci/credential-offers"
  "/oidc4vci/credentials"
  "/oidc4vci/deferred-credentials"
  "/token"
)

for endpoint in "${oidc_endpoints[@]}"; do
  contains_literal "${RUNBOOK_FILE}" "${endpoint}" "runbook must reference endpoint"
  if [[ "${endpoint}" == "/token" ]]; then
    gateway_endpoint="/v1/auth/token"
  else
    gateway_endpoint="/v1/auth${endpoint}"
  fi
  contains_literal "${GATEWAY_FILE}" "${gateway_endpoint}" "gateway must expose endpoint"
  contains_literal "${RUST_SDK_FILE}" "${gateway_endpoint}" "rust sdk must expose endpoint"
  contains_any_literal "${TS_SDK_FILE}" "${gateway_endpoint}" "${gateway_endpoint#/}" "typescript sdk must expose endpoint"
done

contains_literal "${RUNBOOK_FILE}" "direct_post_jwt_encryption_supported" "runbook must document encryption profile signal"
contains_literal "${RUNBOOK_FILE}" "authorization_encryption_alg_values_supported" "runbook must document encryption alg metadata"
contains_literal "${RUNBOOK_FILE}" "authorization_encryption_enc_values_supported" "runbook must document encryption enc metadata"

contains_literal "${BRIDGE_FILE}" "\"response_modes_supported\": [\"direct_post\", \"direct_post.jwt\"]" "bridge metadata must advertise direct_post.jwt"
contains_literal "${BRIDGE_FILE}" "\"direct_post_jwt_encryption_supported\": false" "bridge metadata must signal encryption-disabled profile"
contains_literal "${BRIDGE_FILE}" "\"authorization_encryption_alg_values_supported\": []" "bridge metadata must expose empty encryption alg list"
contains_literal "${BRIDGE_FILE}" "\"authorization_encryption_enc_values_supported\": []" "bridge metadata must expose empty encryption enc list"
contains_literal "${BRIDGE_FILE}" "encrypted direct_post.jwt responses are not enabled" "bridge must reject encrypted direct_post.jwt while profile is disabled"

contains_literal "${GATEWAY_FILE}" "direct_post_jwt_encryption_supported" "gateway tests must assert encryption capability signal"
contains_literal "${RUST_SDK_FILE}" "direct_post_jwt_encryption_supported" "rust sdk tests must assert encryption capability signal"
contains_literal "${TS_SDK_TEST_FILE}" "direct_post_jwt_encryption_supported" "typescript sdk tests must assert encryption capability signal"

if (( failures > 0 )); then
  echo "OIDC4 contract drift validation failed with ${failures} error(s)." >&2
  exit 1
fi

echo "OIDC4 contract drift validation passed."
