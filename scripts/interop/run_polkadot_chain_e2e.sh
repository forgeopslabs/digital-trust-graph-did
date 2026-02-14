#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ARTIFACT_DIR="${ARTIFACT_DIR:-${ROOT_DIR}/artifacts/polkadot-e2e}"
PROFILE="${PROFILE:-dev}"
E2E_DEVNET_BACKEND="${E2E_DEVNET_BACKEND:-omni-dev}"
CHAIN_SIGNER_URI="${CHAIN_SIGNER_URI:-//Alice}"
KEEP_STACK_RUNNING="${KEEP_STACK_RUNNING:-false}"

RESOLVER_PORT="${RESOLVER_PORT:-18081}"
OIDC_PORT="${OIDC_PORT:-18082}"
VC_PORT="${VC_PORT:-18083}"
GATEWAY_PORT="${GATEWAY_PORT:-18080}"

RESOLVER_BASE_URL="http://127.0.0.1:${RESOLVER_PORT}"
OIDC_BASE_URL="http://127.0.0.1:${OIDC_PORT}"
VC_BASE_URL="http://127.0.0.1:${VC_PORT}"
GATEWAY_BASE_URL="http://127.0.0.1:${GATEWAY_PORT}"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$"
DID="${DID:-did:dtg:dev:e2e:${RUN_ID}}"
CLIENT_ID="${CLIENT_ID:-wallet-ui}"
DOMAIN="${DOMAIN:-wallet.local}"
REDIRECT_URI="${REDIRECT_URI:-http://localhost:3000/callback}"
SCOPE="${SCOPE:-openid did_auth}"
STATE="${STATE:-state-${RUN_ID}}"
NONCE="${NONCE:-nonce-${RUN_ID}}"
RECOVERY_PROOF="${RECOVERY_PROOF:-e2e-recovery-${RUN_ID}}"
ACTOR="${ACTOR:-${DID}}"

VM1="${DID}#key-1"
VM2="${DID}#key-2"

CHAIN_RPC_PORT=""
CHAIN_RPC_URL=""
CHAIN_WS_URL=""
FAILED=0
LIFECYCLE_COMPLETE=0
AUTH_COMPLETE=0
AUTHORIZATION_CODE=""

RESOLVER_LOG="${ARTIFACT_DIR}/resolver.log"
OIDC_LOG="${ARTIFACT_DIR}/oidc.log"
VC_LOG="${ARTIFACT_DIR}/vc.log"
GATEWAY_LOG="${ARTIFACT_DIR}/gateway.log"
REPORT_FILE="${ARTIFACT_DIR}/report.json"
TRACE_DIR="${ARTIFACT_DIR}/traces"
KEY_DIR="${ARTIFACT_DIR}/keys"
TMP_DIR="${ARTIFACT_DIR}/tmp"

mkdir -p "${ARTIFACT_DIR}" "${TRACE_DIR}" "${KEY_DIR}" "${TMP_DIR}"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    fail "missing required command: $1"
  fi
}

fail() {
  FAILED=1
  echo "$1" >&2
  exit 1
}

wait_for_http() {
  local endpoint="$1"
  local expect_regex="$2"
  local timeout_seconds="${3:-120}"
  local started_at
  started_at="$(date +%s)"

  while true; do
    local code
    code="$(curl -sS -o /dev/null -w "%{http_code}" "${endpoint}" || true)"
    if [[ "${code}" =~ ${expect_regex} ]]; then
      return 0
    fi
    if (( "$(date +%s)" - started_at >= timeout_seconds )); then
      echo "timeout waiting for ${endpoint}; last status=${code}, expected=${expect_regex}" >&2
      return 1
    fi
    sleep 1
  done
}

wait_for_chain_finalized_head() {
  local timeout_seconds="${1:-180}"
  local started_at
  started_at="$(date +%s)"

  while true; do
    local body
    local finalized_head
    body="$(curl -sS -m 10 "${CHAIN_RPC_URL}" \
      -H 'content-type: application/json' \
      -d '{"jsonrpc":"2.0","id":1,"method":"chain_getFinalizedHead","params":[]}' || true)"
    finalized_head="$(printf '%s' "${body}" | jq -r '.result // ""' 2>/dev/null || true)"
    if [[ "${finalized_head}" =~ ^0x[0-9a-fA-F]+$ ]]; then
      return 0
    fi
    if (( "$(date +%s)" - started_at >= timeout_seconds )); then
      fail "timeout waiting for finalized head on ${CHAIN_RPC_URL}"
    fi
    sleep 1
  done
}

request_json() {
  local method="$1"
  local url="$2"
  local data="$3"
  local expect_regex="$4"
  local output_file="$5"
  local attempts="${6:-6}"
  local delay_seconds="${7:-1}"
  local timeout_seconds="${8:-30}"

  for attempt in $(seq 1 "${attempts}"); do
    local response
    response="$(curl -sS -m "${timeout_seconds}" -X "${method}" "${url}" \
      -H 'content-type: application/json' \
      --data "${data}" \
      -w $'\n%{http_code}' || true)"
    local status="${response##*$'\n'}"
    local body="${response%$'\n'*}"
    printf '%s' "${body}" >"${output_file}"

    if [[ "${status}" =~ ${expect_regex} ]]; then
      return 0
    fi
    sleep "${delay_seconds}"
    echo "retrying ${method} ${url}; attempt=${attempt}/${attempts}, status=${status}" >&2
  done

  echo "${method} ${url} failed; expected=${expect_regex}" >&2
  cat "${output_file}" >&2 || true
  return 1
}

request_form() {
  local url="$1"
  local payload="$2"
  local expect_regex="$3"
  local output_file="$4"
  local attempts="${5:-6}"
  local delay_seconds="${6:-1}"

  for attempt in $(seq 1 "${attempts}"); do
    local response
    response="$(curl -sS -m 30 "${url}" \
      -H 'content-type: application/x-www-form-urlencoded' \
      --data "${payload}" \
      -w $'\n%{http_code}' || true)"
    local status="${response##*$'\n'}"
    local body="${response%$'\n'*}"
    printf '%s' "${body}" >"${output_file}"

    if [[ "${status}" =~ ${expect_regex} ]]; then
      return 0
    fi
    sleep "${delay_seconds}"
    echo "retrying form POST ${url}; attempt=${attempt}/${attempts}, status=${status}" >&2
  done

  echo "form POST ${url} failed; expected=${expect_regex}" >&2
  cat "${output_file}" >&2 || true
  return 1
}

collect_trace() {
  local name="$1"
  local endpoint="$2"
  curl -sS -m 15 "${endpoint}" >"${TRACE_DIR}/${name}.json" || true
}

collect_chain_trace() {
  local name="$1"
  local rpc_method="$2"
  local params_json="$3"
  curl -sS -m 15 "${CHAIN_RPC_URL}" \
    -H 'content-type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"${rpc_method}\",\"params\":${params_json}}" \
    >"${TRACE_DIR}/${name}.json" || true
}

load_profile_ports() {
  local profile_path="${ROOT_DIR}/chain/config/${PROFILE}.env"
  if [ ! -f "${profile_path}" ]; then
    fail "profile config not found: ${profile_path}"
  fi

  # shellcheck disable=SC1090
  source "${profile_path}"
  local rpc_port="${RPC_PORT:-9944}"
  local para_rpc_port="${PARA_RPC_PORT:-9988}"

  if [ "${E2E_DEVNET_BACKEND}" = "zombienet" ]; then
    CHAIN_RPC_PORT="${para_rpc_port}"
  else
    CHAIN_RPC_PORT="${rpc_port}"
  fi

  CHAIN_RPC_URL="http://127.0.0.1:${CHAIN_RPC_PORT}"
  CHAIN_WS_URL="ws://127.0.0.1:${CHAIN_RPC_PORT}"
}

collect_diagnostics() {
  collect_trace "resolver-readyz" "${RESOLVER_BASE_URL}/readyz"
  collect_trace "oidc-readyz" "${OIDC_BASE_URL}/readyz"
  collect_trace "vc-readyz" "${VC_BASE_URL}/readyz"
  collect_trace "gateway-readyz" "${GATEWAY_BASE_URL}/readyz"
  collect_trace "did-latest" "${RESOLVER_BASE_URL}/v1/dids/${DID}"
  collect_trace "did-history" "${RESOLVER_BASE_URL}/v1/dids/${DID}/history"
  collect_chain_trace "chain-finalized-head" "chain_getFinalizedHead" "[]"
}

cleanup() {
  set +e

  if [ "${FAILED}" -ne 0 ]; then
    collect_diagnostics
  fi

  if [ "${KEEP_STACK_RUNNING}" != "true" ]; then
    if [ -n "${GATEWAY_PID:-}" ] && kill -0 "${GATEWAY_PID}" >/dev/null 2>&1; then
      kill "${GATEWAY_PID}" >/dev/null 2>&1 || true
    fi
    if [ -n "${OIDC_PID:-}" ] && kill -0 "${OIDC_PID}" >/dev/null 2>&1; then
      kill "${OIDC_PID}" >/dev/null 2>&1 || true
    fi
    if [ -n "${VC_PID:-}" ] && kill -0 "${VC_PID}" >/dev/null 2>&1; then
      kill "${VC_PID}" >/dev/null 2>&1 || true
    fi
    if [ -n "${RESOLVER_PID:-}" ] && kill -0 "${RESOLVER_PID}" >/dev/null 2>&1; then
      kill "${RESOLVER_PID}" >/dev/null 2>&1 || true
    fi
    DEVNET_BACKEND="${E2E_DEVNET_BACKEND}" \
      "${ROOT_DIR}/scripts/run_local_devnet.sh" stop "${PROFILE}" >/dev/null 2>&1 || true
  fi

  if [ -f "${ROOT_DIR}/.local/devnet/${PROFILE}.log" ]; then
    cp "${ROOT_DIR}/.local/devnet/${PROFILE}.log" "${ARTIFACT_DIR}/devnet.log" || true
  fi

  jq -n \
    --arg generatedAt "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg backend "${E2E_DEVNET_BACKEND}" \
    --arg profile "${PROFILE}" \
    --arg did "${DID}" \
    --arg lifecycleComplete "${LIFECYCLE_COMPLETE}" \
    --arg authComplete "${AUTH_COMPLETE}" \
    --arg authorizationCode "${AUTHORIZATION_CODE}" \
    --arg failed "${FAILED}" \
    --arg chainRpcUrl "${CHAIN_RPC_URL}" \
    --arg chainWsUrl "${CHAIN_WS_URL}" \
    '{
      generatedAt: $generatedAt,
      backend: $backend,
      profile: $profile,
      did: $did,
      lifecycleComplete: ($lifecycleComplete == "1"),
      authComplete: ($authComplete == "1"),
      authorizationCode: (if $authorizationCode == "" then null else $authorizationCode end),
      failed: ($failed == "1"),
      chainRpcUrl: $chainRpcUrl,
      chainWsUrl: $chainWsUrl
    }' >"${REPORT_FILE}"
}

trap 'FAILED=1' ERR
trap cleanup EXIT

require_cmd cargo
require_cmd curl
require_cmd jq
require_cmd openssl
load_profile_ports

echo "Starting devnet (backend=${E2E_DEVNET_BACKEND}, profile=${PROFILE})"
DEVNET_BACKEND="${E2E_DEVNET_BACKEND}" \
  "${ROOT_DIR}/scripts/run_local_devnet.sh" start "${PROFILE}" | tee "${ARTIFACT_DIR}/devnet-start.txt"

wait_for_http "${CHAIN_RPC_URL}" "405|415|200|400" 180
wait_for_chain_finalized_head 180

echo "Starting resolver-service in chain mode"
(
  cd "${ROOT_DIR}"
  PORT="${RESOLVER_PORT}" \
  RESOLVER_BACKEND=chain \
  CHAIN_WS_URL="${CHAIN_WS_URL}" \
  CHAIN_SIGNER_URI="${CHAIN_SIGNER_URI}" \
  cargo run -p resolver-service >"${RESOLVER_LOG}" 2>&1
) &
RESOLVER_PID="$!"
wait_for_http "${RESOLVER_BASE_URL}/readyz" "200" 180

echo "Starting oidc-bridge-service"
(
  cd "${ROOT_DIR}"
  PORT="${OIDC_PORT}" \
  RESOLVER_BASE_URL="${RESOLVER_BASE_URL}" \
  OIDC_AUTH_STATE_BACKEND=sqlite \
  OIDC_AUTH_STATE_SQLITE_PATH="${ARTIFACT_DIR}/oidc-auth-state.db" \
  cargo run -p oidc-bridge-service >"${OIDC_LOG}" 2>&1
) &
OIDC_PID="$!"
wait_for_http "${OIDC_BASE_URL}/readyz" "200" 180

echo "Starting vc-service"
(
  cd "${ROOT_DIR}"
  PORT="${VC_PORT}" \
  RESOLVER_BASE_URL="${RESOLVER_BASE_URL}" \
  cargo run -p vc-service >"${VC_LOG}" 2>&1
) &
VC_PID="$!"
wait_for_http "${VC_BASE_URL}/readyz" "200" 180

echo "Starting api-gateway"
(
  cd "${ROOT_DIR}"
  PORT="${GATEWAY_PORT}" \
  RESOLVER_BASE_URL="${RESOLVER_BASE_URL}" \
  OIDC_BASE_URL="${OIDC_BASE_URL}" \
  VC_BASE_URL="${VC_BASE_URL}" \
  cargo run -p api-gateway >"${GATEWAY_LOG}" 2>&1
) &
GATEWAY_PID="$!"
wait_for_http "${GATEWAY_BASE_URL}/readyz" "200" 180

echo "Generating deterministic DID key material"
openssl genpkey -algorithm Ed25519 -out "${KEY_DIR}/did-key1.pem" >/dev/null 2>&1
openssl genpkey -algorithm Ed25519 -out "${KEY_DIR}/did-key2.pem" >/dev/null 2>&1
PUBLIC_KEY1_B64="$(
  openssl pkey -in "${KEY_DIR}/did-key1.pem" -pubout -outform DER 2>/dev/null \
    | tail -c 32 \
    | base64 \
    | tr -d '\n'
)"
PUBLIC_KEY2_B64="$(
  openssl pkey -in "${KEY_DIR}/did-key2.pem" -pubout -outform DER 2>/dev/null \
    | tail -c 32 \
    | base64 \
    | tr -d '\n'
)"

CREATE_PAYLOAD="$(
  jq -n \
    --arg did "${DID}" \
    --arg vm1 "${VM1}" \
    --arg pk1 "base64:${PUBLIC_KEY1_B64}" \
    --arg actor "${ACTOR}" \
    --arg recoveryCommitment "${RECOVERY_PROOF}" \
    '{
      did: $did,
      controller: $did,
      verificationMethod: [{
        id: $vm1,
        controller: $did,
        keyType: "ed25519",
        publicKeyMultibase: $pk1
      }],
      authentication: [$vm1],
      assertionMethod: [$vm1],
      service: [],
      recoveryCommitment: $recoveryCommitment,
      actor: $actor
    }'
)"
request_json \
  "POST" \
  "${RESOLVER_BASE_URL}/v1/dids" \
  "${CREATE_PAYLOAD}" \
  "200|409" \
  "${TRACE_DIR}/did-create.json" \
  1 \
  1 \
  120

CREATE_VERSION="$(jq -r '.document.version // 0' "${TRACE_DIR}/did-create.json")"
if [ "${CREATE_VERSION}" = "0" ]; then
  CREATE_VERSION="$(curl -sS "${RESOLVER_BASE_URL}/v1/dids/${DID}" | jq -r '.metadata.version')"
fi

UPDATE_PAYLOAD="$(
  jq -n \
    --arg did "${DID}" \
    --arg actor "${ACTOR}" \
    --argjson prevVersion "${CREATE_VERSION}" \
    '{
      patch: {
        addServices: [{
          id: ($did + "#svc-1"),
          serviceType: "LinkedDomains",
          serviceEndpoint: "https://wallet.local"
        }]
      },
      prevVersion: $prevVersion,
      actor: $actor
    }'
)"
request_json \
  "PATCH" \
  "${RESOLVER_BASE_URL}/v1/dids/${DID}" \
  "${UPDATE_PAYLOAD}" \
  "200" \
  "${TRACE_DIR}/did-update.json" \
  1 \
  1 \
  120

ROTATE_PAYLOAD="$(
  jq -n \
    --arg did "${DID}" \
    --arg vm1 "${VM1}" \
    --arg vm2 "${VM2}" \
    --arg pk2 "base64:${PUBLIC_KEY2_B64}" \
    --arg actor "${ACTOR}" \
    --argjson prevVersion 2 \
    '{
      previousKeyId: $vm1,
      replacement: {
        id: $vm2,
        controller: $did,
        keyType: "ed25519",
        publicKeyMultibase: $pk2
      },
      prevVersion: $prevVersion,
      actor: $actor
    }'
)"
request_json \
  "POST" \
  "${RESOLVER_BASE_URL}/v1/dids/${DID}/rotate-key" \
  "${ROTATE_PAYLOAD}" \
  "200" \
  "${TRACE_DIR}/did-rotate.json" \
  1 \
  1 \
  120

DEACTIVATE_PAYLOAD="$(
  jq -n --arg actor "${ACTOR}" --argjson prevVersion 3 '{prevVersion: $prevVersion, actor: $actor}'
)"
request_json \
  "POST" \
  "${RESOLVER_BASE_URL}/v1/dids/${DID}/deactivate" \
  "${DEACTIVATE_PAYLOAD}" \
  "200" \
  "${TRACE_DIR}/did-deactivate.json" \
  1 \
  1 \
  120

RECOVER_PAYLOAD="$(
  jq -n \
    --arg did "${DID}" \
    --arg vm2 "${VM2}" \
    --arg pk2 "base64:${PUBLIC_KEY2_B64}" \
    --arg actor "${ACTOR}" \
    --arg recoveryProof "${RECOVERY_PROOF}" \
    --argjson prevVersion 4 \
    '{
      replacementMethods: [{
        id: $vm2,
        controller: $did,
        keyType: "ed25519",
        publicKeyMultibase: $pk2
      }],
      authentication: [$vm2],
      assertionMethod: [$vm2],
      controller: $did,
      controllers: [$did],
      prevVersion: $prevVersion,
      recoveryProof: $recoveryProof,
      actor: $actor
    }'
)"
request_json \
  "POST" \
  "${RESOLVER_BASE_URL}/v1/dids/${DID}/recover" \
  "${RECOVER_PAYLOAD}" \
  "200" \
  "${TRACE_DIR}/did-recover.json" \
  1 \
  1 \
  120

curl -sS "${RESOLVER_BASE_URL}/v1/dids/${DID}/history" >"${TRACE_DIR}/did-history.json"
jq -e '
  (.events | length) >= 5 and
  ((.events | map(.action)) | index("Created") != null) and
  ((.events | map(.action)) | index("Updated") != null) and
  ((.events | map(.action)) | index("KeyRotated") != null) and
  ((.events | map(.action)) | index("Deactivated") != null) and
  ((.events | map(.action)) | index("Recovered") != null)
' "${TRACE_DIR}/did-history.json" >/dev/null

LIFECYCLE_COMPLETE=1
echo "DID lifecycle smoke passed for ${DID}"

curl -sS -G "${GATEWAY_BASE_URL}/v1/auth/authorize" \
  --data-urlencode "response_type=code" \
  --data-urlencode "client_id=${CLIENT_ID}" \
  --data-urlencode "redirect_uri=${REDIRECT_URI}" \
  --data-urlencode "scope=${SCOPE}" \
  --data-urlencode "nonce=${NONCE}" \
  --data-urlencode "domain=${DOMAIN}" \
  --data-urlencode "did=${DID}" \
  --data-urlencode "state=${STATE}" >"${TRACE_DIR}/auth-authorize-bootstrap.json"
jq -e '.status == "challenge_required"' "${TRACE_DIR}/auth-authorize-bootstrap.json" >/dev/null

CHALLENGE_PAYLOAD="$(
  jq -n \
    --arg did "${DID}" \
    --arg clientId "${CLIENT_ID}" \
    --arg domain "${DOMAIN}" \
    --arg audience "${CLIENT_ID}" \
    --arg redirectUri "${REDIRECT_URI}" \
    --arg scope "${SCOPE}" \
    --arg state "${STATE}" \
    --arg nonce "${NONCE}" \
    '{
      did: $did,
      clientId: $clientId,
      domain: $domain,
      audience: $audience,
      redirectUri: $redirectUri,
      scope: $scope,
      state: $state,
      nonce: $nonce
    }'
)"
request_json "POST" "${GATEWAY_BASE_URL}/v1/auth/challenge" "${CHALLENGE_PAYLOAD}" "200" "${TRACE_DIR}/auth-challenge.json"

CHALLENGE_ID="$(jq -r '.challengeId' "${TRACE_DIR}/auth-challenge.json")"
CHALLENGE_MESSAGE="$(jq -r '.message' "${TRACE_DIR}/auth-challenge.json")"
printf '%s' "${CHALLENGE_MESSAGE}" >"${TMP_DIR}/challenge.txt"
openssl pkeyutl -sign -rawin \
  -inkey "${KEY_DIR}/did-key2.pem" \
  -in "${TMP_DIR}/challenge.txt" \
  -out "${TMP_DIR}/challenge.sig"
SIGNATURE_BASE64="$(base64 <"${TMP_DIR}/challenge.sig" | tr -d '\n')"

VERIFY_PAYLOAD="$(
  jq -n \
    --arg challengeId "${CHALLENGE_ID}" \
    --arg did "${DID}" \
    --arg signatureBase64 "${SIGNATURE_BASE64}" \
    --arg verificationMethodId "${VM2}" \
    '{
      challengeId: $challengeId,
      did: $did,
      signatureBase64: $signatureBase64,
      verificationMethodId: $verificationMethodId
    }'
)"
request_json "POST" "${GATEWAY_BASE_URL}/v1/auth/verify" "${VERIFY_PAYLOAD}" "200" "${TRACE_DIR}/auth-verify.json"
jq -e '.valid == true and (.authorizationCode != null)' "${TRACE_DIR}/auth-verify.json" >/dev/null
AUTHORIZATION_CODE="$(jq -r '.authorizationCode' "${TRACE_DIR}/auth-verify.json")"

AUTH_REDIRECT_STATUS="$(
  curl -sS -o "${TRACE_DIR}/auth-authorize-redirect.body" \
    -D "${TRACE_DIR}/auth-authorize-redirect.headers" \
    -w "%{http_code}" \
    -G "${GATEWAY_BASE_URL}/v1/auth/authorize" \
    --data-urlencode "response_type=code" \
    --data-urlencode "client_id=${CLIENT_ID}" \
    --data-urlencode "redirect_uri=${REDIRECT_URI}" \
    --data-urlencode "scope=${SCOPE}" \
    --data-urlencode "nonce=${NONCE}" \
    --data-urlencode "domain=${DOMAIN}" \
    --data-urlencode "did=${DID}" \
    --data-urlencode "state=${STATE}" \
    --data-urlencode "code=${AUTHORIZATION_CODE}"
)"
if [ "${AUTH_REDIRECT_STATUS}" != "307" ]; then
  fail "expected authorize redirect status 307, received ${AUTH_REDIRECT_STATUS}"
fi

TOKEN_JSON_PAYLOAD="$(
  jq -n \
    --arg grantType "authorization_code" \
    --arg code "${AUTHORIZATION_CODE}" \
    --arg clientId "${CLIENT_ID}" \
    --arg redirectUri "${REDIRECT_URI}" \
    '{
      grantType: $grantType,
      code: $code,
      clientId: $clientId,
      redirectUri: $redirectUri
    }'
)"
request_json "POST" "${GATEWAY_BASE_URL}/v1/auth/token" "${TOKEN_JSON_PAYLOAD}" "200" "${TRACE_DIR}/auth-token.json"
jq -e '(.accessToken | type == "string" and length > 20) and (.idToken | type == "string" and length > 20)' "${TRACE_DIR}/auth-token.json" >/dev/null

AUTH_COMPLETE=1
echo "Auth flow smoke passed for ${DID}"

collect_diagnostics
echo "E2E completed successfully. Artifacts: ${ARTIFACT_DIR}"
