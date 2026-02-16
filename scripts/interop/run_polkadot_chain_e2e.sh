#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ARTIFACT_DIR="${ARTIFACT_DIR:-${ROOT_DIR}/artifacts/polkadot-e2e}"
PROFILE="${PROFILE:-dev}"
E2E_DEVNET_BACKEND="${E2E_DEVNET_BACKEND:-omni-dev}"
WALLET_SIGNER_URI="${WALLET_SIGNER_URI:-//Alice}"
UNAUTHORIZED_SIGNER_URI="${UNAUTHORIZED_SIGNER_URI:-//Bob}"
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
WALLET_HELPER_BIN="${ROOT_DIR}/target/debug/examples/wallet_tx_intent_submit"
FAILED=0
LIFECYCLE_COMPLETE=0
AUTH_COMPLETE=0
FAILURE_INJECTION_COMPLETE=0
AUTHORIZATION_CODE=""
SIGNER_ACCOUNT=""
UNAUTHORIZED_SIGNER_ACCOUNT=""

RESOLVER_LOG="${ARTIFACT_DIR}/resolver.log"
OIDC_LOG="${ARTIFACT_DIR}/oidc.log"
VC_LOG="${ARTIFACT_DIR}/vc.log"
GATEWAY_LOG="${ARTIFACT_DIR}/gateway.log"
REPORT_FILE="${ARTIFACT_DIR}/report.json"
TRACE_DIR="${ARTIFACT_DIR}/traces"
KEY_DIR="${ARTIFACT_DIR}/keys"
TMP_DIR="${ARTIFACT_DIR}/tmp"

mkdir -p "${ARTIFACT_DIR}" "${TRACE_DIR}" "${KEY_DIR}" "${TMP_DIR}"
: >"${TRACE_DIR}/tx-receipts.jsonl"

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

request_get() {
  local url="$1"
  local expect_regex="$2"
  local output_file="$3"
  local attempts="${4:-6}"
  local delay_seconds="${5:-1}"
  local timeout_seconds="${6:-30}"

  for attempt in $(seq 1 "${attempts}"); do
    local response
    response="$(curl -sS -m "${timeout_seconds}" "${url}" -w $'\n%{http_code}' || true)"
    local status="${response##*$'\n'}"
    local body="${response%$'\n'*}"
    printf '%s' "${body}" >"${output_file}"

    if [[ "${status}" =~ ${expect_regex} ]]; then
      return 0
    fi
    sleep "${delay_seconds}"
    echo "retrying GET ${url}; attempt=${attempt}/${attempts}, status=${status}" >&2
  done

  echo "GET ${url} failed; expected=${expect_regex}" >&2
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

build_wallet_helper() {
  echo "Building wallet tx-intent helper binary"
  (
    cd "${ROOT_DIR}"
    cargo build -q -p did-chain-client --example wallet_tx_intent_submit
  )
}

resolve_signer_account() {
  local signer_uri="$1"
  local output_file="$2"
  "${WALLET_HELPER_BIN}" account --signer-uri "${signer_uri}" >"${output_file}"
  jq -e '.ok == true and (.signerAccount | type == "string" and length > 10)' "${output_file}" >/dev/null
  jq -r '.signerAccount' "${output_file}"
}

submit_intent_with_wallet() {
  local intent_file="$1"
  local signer_uri="$2"
  local output_file="$3"
  local ws_url="${4:-${CHAIN_WS_URL}}"

  "${WALLET_HELPER_BIN}" sign-submit \
    --ws-url "${ws_url}" \
    --signer-uri "${signer_uri}" \
    --intent-file "${intent_file}" >"${output_file}"
}

wait_for_tx_finalized() {
  local tx_file="$1"
  local status_file="$2"
  local extrinsic_hash
  extrinsic_hash="$(jq -r '.receipt.extrinsicHash // empty' "${tx_file}")"
  if [ -z "${extrinsic_hash}" ]; then
    fail "missing extrinsic hash in ${tx_file}"
  fi

  request_get \
    "${GATEWAY_BASE_URL}/v1/tx-status/${extrinsic_hash}" \
    "200" \
    "${status_file}" \
    20 \
    1 \
    30
  jq -e '.included == true and .finalized == true and .status == "finalized"' "${status_file}" >/dev/null
}

capture_did_snapshot() {
  local stage="$1"
  request_get "${RESOLVER_BASE_URL}/v1/dids/${DID}" "200" "${TRACE_DIR}/did-snapshot-${stage}.json" 12 1 30
  request_get "${RESOLVER_BASE_URL}/v1/dids/${DID}/history" "200" "${TRACE_DIR}/did-history-${stage}.json" 12 1 30
}

capture_tx_block_traces() {
  local tx_file="$1"
  local stage="$2"
  local block_hash
  block_hash="$(jq -r '.receipt.blockHash // empty' "${tx_file}")"
  if [ -n "${block_hash}" ]; then
    collect_chain_trace "tx-${stage}-block" "chain_getBlock" "[\"${block_hash}\"]"
    collect_chain_trace "tx-${stage}-header" "chain_getHeader" "[\"${block_hash}\"]"
  fi
}

record_tx_receipt() {
  local stage="$1"
  local tx_file="$2"
  jq -c --arg stage "${stage}" '
    {
      stage: $stage,
      operation: .operation,
      did: .did,
      nonce: .nonce,
      signerAccount: .signerAccount,
      extrinsicHash: .receipt.extrinsicHash,
      blockHash: .receipt.blockHash,
      blockNumber: .receipt.blockNumber,
      finalized: .receipt.finalized
    }
  ' "${tx_file}" >>"${TRACE_DIR}/tx-receipts.jsonl"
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

  local tx_receipts
  if [ -s "${TRACE_DIR}/tx-receipts.jsonl" ]; then
    tx_receipts="$(jq -s '.' "${TRACE_DIR}/tx-receipts.jsonl" 2>/dev/null || printf '[]')"
  else
    tx_receipts='[]'
  fi

  jq -n \
    --arg generatedAt "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg backend "${E2E_DEVNET_BACKEND}" \
    --arg profile "${PROFILE}" \
    --arg did "${DID}" \
    --arg lifecycleComplete "${LIFECYCLE_COMPLETE}" \
    --arg authComplete "${AUTH_COMPLETE}" \
    --arg failureInjectionComplete "${FAILURE_INJECTION_COMPLETE}" \
    --arg authorizationCode "${AUTHORIZATION_CODE}" \
    --arg signerAccount "${SIGNER_ACCOUNT}" \
    --arg unauthorizedSignerAccount "${UNAUTHORIZED_SIGNER_ACCOUNT}" \
    --arg failed "${FAILED}" \
    --arg chainRpcUrl "${CHAIN_RPC_URL}" \
    --arg chainWsUrl "${CHAIN_WS_URL}" \
    --argjson txReceipts "${tx_receipts}" \
    '{
      generatedAt: $generatedAt,
      backend: $backend,
      profile: $profile,
      did: $did,
      lifecycleComplete: ($lifecycleComplete == "1"),
      authComplete: ($authComplete == "1"),
      failureInjectionComplete: ($failureInjectionComplete == "1"),
      authorizationCode: (if $authorizationCode == "" then null else $authorizationCode end),
      signerAccount: (if $signerAccount == "" then null else $signerAccount end),
      unauthorizedSignerAccount: (if $unauthorizedSignerAccount == "" then null else $unauthorizedSignerAccount end),
      failed: ($failed == "1"),
      chainRpcUrl: $chainRpcUrl,
      chainWsUrl: $chainWsUrl,
      txReceipts: $txReceipts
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

build_wallet_helper
SIGNER_ACCOUNT="$(resolve_signer_account "${WALLET_SIGNER_URI}" "${TRACE_DIR}/wallet-signer-account.json")"
UNAUTHORIZED_SIGNER_ACCOUNT="$(
  resolve_signer_account "${UNAUTHORIZED_SIGNER_URI}" "${TRACE_DIR}/wallet-unauthorized-signer-account.json"
)"

CREATE_REQUEST="$(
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
echo "Validating backend write endpoint is blocked without wallet tx-intent signature path"
request_json \
  "POST" \
  "${RESOLVER_BASE_URL}/v1/dids" \
  "${CREATE_REQUEST}" \
  "400" \
  "${TRACE_DIR}/failure-backend-write-blocked.json" \
  1 \
  1 \
  30
jq -e '
  (.message | type == "string") and
  ((.message | ascii_downcase) | contains("tx-intents"))
' "${TRACE_DIR}/failure-backend-write-blocked.json" >/dev/null

CREATE_INTENT_PAYLOAD="$(
  jq -n \
    --arg signerAccount "${SIGNER_ACCOUNT}" \
    --argjson request "${CREATE_REQUEST}" \
    '{
      signerAccount: $signerAccount,
      request: $request
    }'
)"
request_json \
  "POST" \
  "${GATEWAY_BASE_URL}/v1/tx-intents/dids" \
  "${CREATE_INTENT_PAYLOAD}" \
  "200" \
  "${TRACE_DIR}/intent-create.json" \
  1 \
  1 \
  120

echo "Injecting transient RPC disconnect before successful wallet submit"
if submit_intent_with_wallet \
  "${TRACE_DIR}/intent-create.json" \
  "${WALLET_SIGNER_URI}" \
  "${TRACE_DIR}/failure-transient-rpc-disconnect.json" \
  "ws://127.0.0.1:1"; then
  fail "transient RPC disconnect scenario unexpectedly succeeded"
fi
jq -e '.ok == false' "${TRACE_DIR}/failure-transient-rpc-disconnect.json" >/dev/null
jq -e '
  (.error | type == "string") and
  (
    (.error | ascii_downcase | contains("connection")) or
    (.error | ascii_downcase | contains("timeout")) or
    (.error | ascii_downcase | contains("failed"))
  )
' "${TRACE_DIR}/failure-transient-rpc-disconnect.json" >/dev/null

submit_intent_with_wallet \
  "${TRACE_DIR}/intent-create.json" \
  "${WALLET_SIGNER_URI}" \
  "${TRACE_DIR}/tx-create.json"
jq -e '.ok == true and (.receipt.extrinsicHash | type == "string")' "${TRACE_DIR}/tx-create.json" >/dev/null
wait_for_tx_finalized "${TRACE_DIR}/tx-create.json" "${TRACE_DIR}/tx-status-create.json"
record_tx_receipt "create" "${TRACE_DIR}/tx-create.json"
capture_tx_block_traces "${TRACE_DIR}/tx-create.json" "create"
capture_did_snapshot "create"

echo "Injecting unauthorized signer submission scenario"
UNAUTHORIZED_UPDATE_REQUEST="$(
  jq -n \
    --arg did "${DID}" \
    --arg actor "${ACTOR}" \
    --argjson prevVersion 1 \
    '{
      patch: {
        addServices: [{
          id: ($did + "#svc-unauthorized"),
          serviceType: "LinkedDomains",
          serviceEndpoint: "https://unauthorized.wallet.local"
        }]
      },
      prevVersion: $prevVersion,
      actor: $actor
    }'
)"
UNAUTHORIZED_UPDATE_INTENT_PAYLOAD="$(
  jq -n \
    --arg signerAccount "${UNAUTHORIZED_SIGNER_ACCOUNT}" \
    --argjson request "${UNAUTHORIZED_UPDATE_REQUEST}" \
    '{
      signerAccount: $signerAccount,
      request: $request
    }'
)"
request_json \
  "POST" \
  "${GATEWAY_BASE_URL}/v1/tx-intents/dids/${DID}/update" \
  "${UNAUTHORIZED_UPDATE_INTENT_PAYLOAD}" \
  "200" \
  "${TRACE_DIR}/intent-update-unauthorized.json" \
  1 \
  1 \
  120
if submit_intent_with_wallet \
  "${TRACE_DIR}/intent-update-unauthorized.json" \
  "${UNAUTHORIZED_SIGNER_URI}" \
  "${TRACE_DIR}/failure-unauthorized-signer.json"; then
  fail "unauthorized signer scenario unexpectedly succeeded"
fi
jq -e '.ok == false and .stage == "submit_extrinsic"' "${TRACE_DIR}/failure-unauthorized-signer.json" >/dev/null

echo "Injecting nonce conflict scenario"
UPDATE_REQUEST_A="$(
  jq -n \
    --arg did "${DID}" \
    --arg actor "${ACTOR}" \
    --argjson prevVersion 1 \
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
UPDATE_REQUEST_B="$(
  jq -n \
    --arg did "${DID}" \
    --arg actor "${ACTOR}" \
    --argjson prevVersion 1 \
    '{
      patch: {
        addServices: [{
          id: ($did + "#svc-nonce-conflict"),
          serviceType: "LinkedDomains",
          serviceEndpoint: "https://wallet.local/nonce-conflict"
        }]
      },
      prevVersion: $prevVersion,
      actor: $actor
    }'
)"
UPDATE_INTENT_PAYLOAD_A="$(
  jq -n \
    --arg signerAccount "${SIGNER_ACCOUNT}" \
    --argjson request "${UPDATE_REQUEST_A}" \
    '{
      signerAccount: $signerAccount,
      request: $request
    }'
)"
UPDATE_INTENT_PAYLOAD_B="$(
  jq -n \
    --arg signerAccount "${SIGNER_ACCOUNT}" \
    --argjson request "${UPDATE_REQUEST_B}" \
    '{
      signerAccount: $signerAccount,
      request: $request
    }'
)"
request_json \
  "POST" \
  "${GATEWAY_BASE_URL}/v1/tx-intents/dids/${DID}/update" \
  "${UPDATE_INTENT_PAYLOAD_A}" \
  "200" \
  "${TRACE_DIR}/intent-update-a.json" \
  1 \
  1 \
  120
request_json \
  "POST" \
  "${GATEWAY_BASE_URL}/v1/tx-intents/dids/${DID}/update" \
  "${UPDATE_INTENT_PAYLOAD_B}" \
  "200" \
  "${TRACE_DIR}/intent-update-b.json" \
  1 \
  1 \
  120

submit_intent_with_wallet \
  "${TRACE_DIR}/intent-update-a.json" \
  "${WALLET_SIGNER_URI}" \
  "${TRACE_DIR}/tx-update.json"
jq -e '.ok == true and .operation == "did.update"' "${TRACE_DIR}/tx-update.json" >/dev/null
wait_for_tx_finalized "${TRACE_DIR}/tx-update.json" "${TRACE_DIR}/tx-status-update.json"
record_tx_receipt "update" "${TRACE_DIR}/tx-update.json"
capture_tx_block_traces "${TRACE_DIR}/tx-update.json" "update"
capture_did_snapshot "update"

if submit_intent_with_wallet \
  "${TRACE_DIR}/intent-update-b.json" \
  "${WALLET_SIGNER_URI}" \
  "${TRACE_DIR}/failure-nonce-conflict.json"; then
  fail "nonce conflict scenario unexpectedly succeeded"
fi
jq -e '.ok == false and .stage == "submit_extrinsic"' "${TRACE_DIR}/failure-nonce-conflict.json" >/dev/null
jq -e '
  (.error | type == "string") and
  (
    (.error | ascii_downcase | contains("nonce")) or
    (.error | ascii_downcase | contains("priority")) or
    (.error | ascii_downcase | contains("stale")) or
    (.error | ascii_downcase | contains("already imported")) or
    (.error | ascii_downcase | contains("outdated"))
  )
' "${TRACE_DIR}/failure-nonce-conflict.json" >/dev/null

ROTATE_REQUEST="$(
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
ROTATE_INTENT_PAYLOAD="$(
  jq -n \
    --arg signerAccount "${SIGNER_ACCOUNT}" \
    --argjson request "${ROTATE_REQUEST}" \
    '{
      signerAccount: $signerAccount,
      request: $request
    }'
)"
request_json \
  "POST" \
  "${GATEWAY_BASE_URL}/v1/tx-intents/dids/${DID}/rotate-key" \
  "${ROTATE_INTENT_PAYLOAD}" \
  "200" \
  "${TRACE_DIR}/intent-rotate.json" \
  1 \
  1 \
  120
submit_intent_with_wallet \
  "${TRACE_DIR}/intent-rotate.json" \
  "${WALLET_SIGNER_URI}" \
  "${TRACE_DIR}/tx-rotate.json"
jq -e '.ok == true and .operation == "did.rotate_keys"' "${TRACE_DIR}/tx-rotate.json" >/dev/null
wait_for_tx_finalized "${TRACE_DIR}/tx-rotate.json" "${TRACE_DIR}/tx-status-rotate.json"
record_tx_receipt "rotate" "${TRACE_DIR}/tx-rotate.json"
capture_tx_block_traces "${TRACE_DIR}/tx-rotate.json" "rotate"
capture_did_snapshot "rotate"

DEACTIVATE_REQUEST="$(
  jq -n --arg actor "${ACTOR}" --argjson prevVersion 3 '{prevVersion: $prevVersion, actor: $actor}'
)"
DEACTIVATE_INTENT_PAYLOAD="$(
  jq -n \
    --arg signerAccount "${SIGNER_ACCOUNT}" \
    --argjson request "${DEACTIVATE_REQUEST}" \
    '{
      signerAccount: $signerAccount,
      request: $request
    }'
)"
request_json \
  "POST" \
  "${GATEWAY_BASE_URL}/v1/tx-intents/dids/${DID}/deactivate" \
  "${DEACTIVATE_INTENT_PAYLOAD}" \
  "200" \
  "${TRACE_DIR}/intent-deactivate.json" \
  1 \
  1 \
  120
submit_intent_with_wallet \
  "${TRACE_DIR}/intent-deactivate.json" \
  "${WALLET_SIGNER_URI}" \
  "${TRACE_DIR}/tx-deactivate.json"
jq -e '.ok == true and .operation == "did.deactivate"' "${TRACE_DIR}/tx-deactivate.json" >/dev/null
wait_for_tx_finalized "${TRACE_DIR}/tx-deactivate.json" "${TRACE_DIR}/tx-status-deactivate.json"
record_tx_receipt "deactivate" "${TRACE_DIR}/tx-deactivate.json"
capture_tx_block_traces "${TRACE_DIR}/tx-deactivate.json" "deactivate"
capture_did_snapshot "deactivate"

RECOVER_REQUEST="$(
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
RECOVER_INTENT_PAYLOAD="$(
  jq -n \
    --arg signerAccount "${SIGNER_ACCOUNT}" \
    --argjson request "${RECOVER_REQUEST}" \
    '{
      signerAccount: $signerAccount,
      request: $request
    }'
)"
request_json \
  "POST" \
  "${GATEWAY_BASE_URL}/v1/tx-intents/dids/${DID}/recover" \
  "${RECOVER_INTENT_PAYLOAD}" \
  "200" \
  "${TRACE_DIR}/intent-recover.json" \
  1 \
  1 \
  120
submit_intent_with_wallet \
  "${TRACE_DIR}/intent-recover.json" \
  "${WALLET_SIGNER_URI}" \
  "${TRACE_DIR}/tx-recover.json"
jq -e '.ok == true and .operation == "did.recover"' "${TRACE_DIR}/tx-recover.json" >/dev/null
wait_for_tx_finalized "${TRACE_DIR}/tx-recover.json" "${TRACE_DIR}/tx-status-recover.json"
record_tx_receipt "recover" "${TRACE_DIR}/tx-recover.json"
capture_tx_block_traces "${TRACE_DIR}/tx-recover.json" "recover"
capture_did_snapshot "recover"

FAILURE_INJECTION_COMPLETE=1

request_get "${RESOLVER_BASE_URL}/v1/dids/${DID}/history" "200" "${TRACE_DIR}/did-history.json" 12 1 30
jq -e '
  (.events | length) >= 5 and
  ((.events | map(.action)) | index("Created") != null) and
  ((.events | map(.action)) | index("Updated") != null) and
  ((.events | map(.action)) | index("KeyRotated") != null) and
  ((.events | map(.action)) | index("Deactivated") != null) and
  ((.events | map(.action)) | index("Recovered") != null)
' "${TRACE_DIR}/did-history.json" >/dev/null

LIFECYCLE_COMPLETE=1
echo "Wallet-signed DID lifecycle + failure-injection scenarios passed for ${DID}"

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
