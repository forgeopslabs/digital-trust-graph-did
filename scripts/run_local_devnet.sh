#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHAIN_DIR="${CHAIN_DIR:-${ROOT_DIR}/chain/parachain-template}"
PROFILE="${2:-dev}"
PROFILE_PATH="${ROOT_DIR}/chain/config/${PROFILE}.env"
STATE_ROOT="${ROOT_DIR}/.local/devnet"
PID_FILE="${STATE_ROOT}/${PROFILE}.pid"
LOG_FILE="${STATE_ROOT}/${PROFILE}.log"
CHAIN_SPEC_FILE="${STATE_ROOT}/${PROFILE}-chain-spec.json"
ZOMBIENET_CONFIG_FILE="${STATE_ROOT}/${PROFILE}-zombienet.toml"
ZOMBIENET_DIR="${STATE_ROOT}/${PROFILE}-zombie-net"

if [ $# -lt 1 ]; then
  echo "Usage: $0 <bootstrap|start|stop|status|reset> [dev|staging-local]" >&2
  exit 1
fi

COMMAND="$1"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "missing required command: $1" >&2
    exit 1
  fi
}

load_profile() {
  local env_profile_name="${PROFILE_NAME-}"
  local env_devnet_backend="${DEVNET_BACKEND-}"
  local env_rpc_port="${RPC_PORT-}"
  local env_tmp_mode="${TMP_MODE-}"
  local env_para_id="${PARA_ID-}"
  local env_relay_chain_id="${RELAY_CHAIN_ID-}"
  local env_chain_preset="${CHAIN_PRESET-}"
  local env_dev_block_time_ms="${DEV_BLOCK_TIME_MS-}"
  local env_omni_dev_runtime_features="${OMNI_DEV_RUNTIME_FEATURES-}"
  local env_state_pruning="${STATE_PRUNING-}"
  local env_blocks_pruning="${BLOCKS_PRUNING-}"

  if [ ! -f "${PROFILE_PATH}" ]; then
    echo "profile not found: ${PROFILE_PATH}" >&2
    exit 1
  fi

  # shellcheck disable=SC1090
  source "${PROFILE_PATH}"

  PROFILE_NAME="${PROFILE_NAME:-${PROFILE}}"
  DEVNET_BACKEND="${DEVNET_BACKEND:-zombienet}"

  # Single-node omni-dev settings.
  RPC_PORT="${RPC_PORT:-9944}"
  TMP_MODE="${TMP_MODE:-true}"
  PARA_ID="${PARA_ID:-1000}"
  RELAY_CHAIN_ID="${RELAY_CHAIN_ID:-rococo-local}"
  CHAIN_PRESET="${CHAIN_PRESET:-development}"
  DEV_BLOCK_TIME_MS="${DEV_BLOCK_TIME_MS:-1000}"
  OMNI_DEV_RUNTIME_FEATURES="${OMNI_DEV_RUNTIME_FEATURES:-omni-dev-relaxed-consensus}"
  # Event-sourced resolver reconstruction requires old block state availability.
  # Default local devnet to archive pruning; override with env vars if needed.
  STATE_PRUNING="${STATE_PRUNING:-archive}"
  BLOCKS_PRUNING="${BLOCKS_PRUNING:-archive}"
  RPC_URL="http://127.0.0.1:${RPC_PORT}"

  # Zombienet settings.
  RELAY_RPC_PORT="${RELAY_RPC_PORT:-9944}"
  RELAY_RPC_PORT_B="${RELAY_RPC_PORT_B:-9955}"
  PARA_RPC_PORT="${PARA_RPC_PORT:-9988}"
  RELAY_RPC_URL="http://127.0.0.1:${RELAY_RPC_PORT}"
  PARA_RPC_URL="http://127.0.0.1:${PARA_RPC_PORT}"
  CHAIN_SPEC_PATH="${CHAIN_SPEC_PATH:-${CHAIN_DIR}/dev_chain_spec.json}"
  ZOMBIENET_PROVIDER="${ZOMBIENET_PROVIDER:-native}"
  ZOMBIENET_LOG_TYPE="${ZOMBIENET_LOG_TYPE:-text}"

  # Environment overrides take precedence over profile values.
  if [ -n "${env_profile_name}" ]; then PROFILE_NAME="${env_profile_name}"; fi
  if [ -n "${env_devnet_backend}" ]; then DEVNET_BACKEND="${env_devnet_backend}"; fi
  if [ -n "${env_rpc_port}" ]; then RPC_PORT="${env_rpc_port}"; fi
  if [ -n "${env_tmp_mode}" ]; then TMP_MODE="${env_tmp_mode}"; fi
  if [ -n "${env_para_id}" ]; then PARA_ID="${env_para_id}"; fi
  if [ -n "${env_relay_chain_id}" ]; then RELAY_CHAIN_ID="${env_relay_chain_id}"; fi
  if [ -n "${env_chain_preset}" ]; then CHAIN_PRESET="${env_chain_preset}"; fi
  if [ -n "${env_dev_block_time_ms}" ]; then DEV_BLOCK_TIME_MS="${env_dev_block_time_ms}"; fi
  if [ -n "${env_omni_dev_runtime_features}" ]; then
    OMNI_DEV_RUNTIME_FEATURES="${env_omni_dev_runtime_features}"
  fi
  if [ -n "${env_state_pruning}" ]; then STATE_PRUNING="${env_state_pruning}"; fi
  if [ -n "${env_blocks_pruning}" ]; then BLOCKS_PRUNING="${env_blocks_pruning}"; fi

  RPC_URL="http://127.0.0.1:${RPC_PORT}"
}

is_running() {
  if [ -f "${PID_FILE}" ]; then
    local pid
    pid="$(cat "${PID_FILE}")"
    if kill -0 "${pid}" >/dev/null 2>&1; then
      return 0
    fi
  fi
  return 1
}

rpc_finalized_head() {
  local rpc_url="$1"
  curl -sS "${rpc_url}" \
    -H 'content-type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"chain_getFinalizedHead","params":[]}' 2>/dev/null \
    | sed -n 's/.*"result":"\([^"]*\)".*/\1/p'
}

wait_for_finalized_head() {
  local rpc_url="$1"
  local label="$2"
  local attempts="${3:-180}"
  local finalized_head=""

  for _ in $(seq 1 "${attempts}"); do
    finalized_head="$(rpc_finalized_head "${rpc_url}" || true)"
    if [[ "${finalized_head}" =~ ^0x[0-9a-fA-F]+$ ]]; then
      echo "${label} finalized head: ${finalized_head}"
      return 0
    fi
    sleep 1
  done

  echo "${label} did not produce a finalized head within ${attempts}s" >&2
  return 1
}

bootstrap_template() {
  "${ROOT_DIR}/scripts/bootstrap_parachain_template.sh" "${CHAIN_DIR}"
}

apply_overlay() {
  "${ROOT_DIR}/scripts/apply_parachain_overlay.sh" "${CHAIN_DIR}" >/dev/null
}

resolve_runtime_wasm() {
  RUNTIME_WASM="${CHAIN_DIR}/target/release/wbuild/parachain-template-runtime/parachain_template_runtime.wasm"
  if [ ! -f "${RUNTIME_WASM}" ]; then
    echo "runtime wasm not found at ${RUNTIME_WASM}" >&2
    return 1
  fi
}

generate_chain_spec() {
  local generated="${STATE_ROOT}/chain_spec.json"

  rm -f "${generated}" "${CHAIN_SPEC_FILE}"
  (
    cd "${STATE_ROOT}"
    chain-spec-builder create \
      --relay-chain "${RELAY_CHAIN_ID}" \
      --runtime "${RUNTIME_WASM}" \
      --para-id "${PARA_ID}" \
      named-preset "${CHAIN_PRESET}" >/dev/null
  )

  if [ ! -f "${generated}" ]; then
    echo "failed to generate chain spec using chain-spec-builder" >&2
    return 1
  fi

  mv "${generated}" "${CHAIN_SPEC_FILE}"
}

generate_zombienet_config() {
  if [ ! -f "${CHAIN_SPEC_PATH}" ]; then
    echo "chain spec not found for zombienet: ${CHAIN_SPEC_PATH}" >&2
    return 1
  fi

  cat > "${ZOMBIENET_CONFIG_FILE}" <<CONFIG
[relaychain]
default_command = "polkadot"
chain = "${RELAY_CHAIN_ID}"

[[relaychain.nodes]]
name = "alice"
validator = true
rpc_port = ${RELAY_RPC_PORT}

[[relaychain.nodes]]
name = "bob"
validator = true
rpc_port = ${RELAY_RPC_PORT_B}

[[parachains]]
id = ${PARA_ID}
chain_spec_path = "${CHAIN_SPEC_PATH}"

[parachains.collator]
name = "charlie"
rpc_port = ${PARA_RPC_PORT}
command = "polkadot-omni-node"
CONFIG
}

start_omni_dev() {
  mkdir -p "${STATE_ROOT}"

  if is_running; then
    echo "devnet profile '${PROFILE}' already running (pid $(cat "${PID_FILE}"))"
    return 0
  fi

  if [ ! -d "${CHAIN_DIR}/.git" ]; then
    bootstrap_template
  fi

  apply_overlay

  if [ -n "${OMNI_DEV_RUNTIME_FEATURES}" ]; then
    echo "building runtime wasm for omni-dev (features=${OMNI_DEV_RUNTIME_FEATURES})"
    (
      cd "${CHAIN_DIR}"
      cargo build -p parachain-template-runtime --release --features "${OMNI_DEV_RUNTIME_FEATURES}"
    )
  fi

  if ! resolve_runtime_wasm; then
    bootstrap_template
    resolve_runtime_wasm
  fi

  generate_chain_spec

  local args=(
    "--chain" "${CHAIN_SPEC_FILE}"
    "--dev"
    "--dev-block-time" "${DEV_BLOCK_TIME_MS}"
    "--state-pruning" "${STATE_PRUNING}"
    "--blocks-pruning" "${BLOCKS_PRUNING}"
    "--rpc-port" "${RPC_PORT}"
  )

  if [ "${TMP_MODE}" = "true" ]; then
    args+=("--tmp")
  fi

  nohup polkadot-omni-node "${args[@]}" >"${LOG_FILE}" 2>&1 &
  echo "$!" >"${PID_FILE}"

  if ! wait_for_finalized_head "${RPC_URL}" "parachain" 60; then
    tail -n 40 "${LOG_FILE}" >&2 || true
    stop_omni_dev || true
    return 1
  fi

  echo "devnet '${PROFILE}' started (backend=${DEVNET_BACKEND}, pid $(cat "${PID_FILE}"), rpc ${RPC_URL}, state_pruning=${STATE_PRUNING}, blocks_pruning=${BLOCKS_PRUNING})"
}

start_cargo_node() {
  mkdir -p "${STATE_ROOT}"

  if is_running; then
    echo "devnet profile '${PROFILE}' already running (pid $(cat "${PID_FILE}"))"
    return 0
  fi

  if [ ! -d "${CHAIN_DIR}/.git" ]; then
    bootstrap_template
  fi

  apply_overlay

  echo "building parachain-template-node (release)"
  (
    cd "${CHAIN_DIR}"
    cargo build -p parachain-template-node --release
  )

  local node_binary="${CHAIN_DIR}/target/release/parachain-template-node"
  if [ ! -x "${node_binary}" ]; then
    echo "node binary not found at ${node_binary}" >&2
    return 1
  fi

  local args=(
    "--dev"
    "--state-pruning" "${STATE_PRUNING}"
    "--blocks-pruning" "${BLOCKS_PRUNING}"
    "--rpc-port" "${RPC_PORT}"
  )
  local relay_chain_for_cargo="${CARGO_NODE_RELAY_CHAIN:-${RELAY_CHAIN_ID}}"

  # `parachain-template-node` default dev chain spec uses `rococo-local`, but
  # the bundled relay CLI in this build accepts `rococo` without extra native features.
  if [ "${relay_chain_for_cargo}" = "rococo-local" ]; then
    relay_chain_for_cargo="rococo"
  fi

  if [ "${TMP_MODE}" = "true" ]; then
    args+=("--tmp")
  fi

  nohup "${node_binary}" "${args[@]}" -- --chain "${relay_chain_for_cargo}" >"${LOG_FILE}" 2>&1 &
  echo "$!" >"${PID_FILE}"

  if ! wait_for_finalized_head "${RPC_URL}" "cargo-node parachain" 240; then
    tail -n 80 "${LOG_FILE}" >&2 || true
    stop_cargo_node || true
    return 1
  fi

  echo "devnet '${PROFILE}' started (backend=${DEVNET_BACKEND}, pid $(cat "${PID_FILE}"), rpc ${RPC_URL}, state_pruning=${STATE_PRUNING}, blocks_pruning=${BLOCKS_PRUNING})"
}

stop_omni_dev() {
  if ! is_running; then
    echo "devnet profile '${PROFILE}' is not running"
    rm -f "${PID_FILE}"
    return 0
  fi

  local pid
  pid="$(cat "${PID_FILE}")"
  kill "${pid}" || true

  for _ in $(seq 1 20); do
    if ! kill -0 "${pid}" >/dev/null 2>&1; then
      break
    fi
    sleep 0.5
  done

  if kill -0 "${pid}" >/dev/null 2>&1; then
    kill -9 "${pid}" || true
  fi

  rm -f "${PID_FILE}"
  echo "devnet '${PROFILE}' stopped"
}

stop_cargo_node() {
  stop_omni_dev
}

status_omni_dev() {
  if ! is_running; then
    echo "devnet '${PROFILE}': stopped"
    return 0
  fi

  local finalized_head
  finalized_head="$(rpc_finalized_head "${RPC_URL}" || true)"
  echo "devnet '${PROFILE}': running (backend=${DEVNET_BACKEND}, pid $(cat "${PID_FILE}"), rpc ${RPC_URL}, finalized_head=${finalized_head:-unavailable})"
}

status_cargo_node() {
  status_omni_dev
}

reset_omni_dev() {
  stop_omni_dev || true
  rm -f "${LOG_FILE}" "${CHAIN_SPEC_FILE}"
  echo "devnet '${PROFILE}' reset complete"
}

reset_cargo_node() {
  reset_omni_dev
}

start_zombienet() {
  mkdir -p "${STATE_ROOT}"

  if is_running; then
    echo "devnet profile '${PROFILE}' already running (pid $(cat "${PID_FILE}"))"
    return 0
  fi

  if [ ! -d "${CHAIN_DIR}/.git" ]; then
    bootstrap_template
  fi

  apply_overlay

  rm -rf "${ZOMBIENET_DIR}"
  generate_zombienet_config

  nohup zombienet \
    -p "${ZOMBIENET_PROVIDER}" \
    -l "${ZOMBIENET_LOG_TYPE}" \
    -d "${ZOMBIENET_DIR}" \
    spawn --monitor "${ZOMBIENET_CONFIG_FILE}" >"${LOG_FILE}" 2>&1 &
  echo "$!" >"${PID_FILE}"

  if ! wait_for_finalized_head "${RELAY_RPC_URL}" "relay chain" 180; then
    tail -n 80 "${LOG_FILE}" >&2 || true
    stop_zombienet || true
    return 1
  fi

  if ! wait_for_finalized_head "${PARA_RPC_URL}" "parachain" 180; then
    tail -n 80 "${LOG_FILE}" >&2 || true
    stop_zombienet || true
    return 1
  fi

  local relay_head
  local para_head
  relay_head="$(rpc_finalized_head "${RELAY_RPC_URL}" || true)"
  para_head="$(rpc_finalized_head "${PARA_RPC_URL}" || true)"

  echo "devnet '${PROFILE}' started (backend=${DEVNET_BACKEND}, pid $(cat "${PID_FILE}"), relay_rpc ${RELAY_RPC_URL}, para_rpc ${PARA_RPC_URL}, relay_finalized=${relay_head:-unavailable}, para_finalized=${para_head:-unavailable})"
}

stop_zombienet() {
  if ! is_running; then
    pkill -f "${ZOMBIENET_DIR}" >/dev/null 2>&1 || true
    echo "devnet profile '${PROFILE}' is not running"
    rm -f "${PID_FILE}"
    return 0
  fi

  local pid
  pid="$(cat "${PID_FILE}")"
  kill "${pid}" || true

  for _ in $(seq 1 30); do
    if ! kill -0 "${pid}" >/dev/null 2>&1; then
      break
    fi
    sleep 0.5
  done

  if kill -0 "${pid}" >/dev/null 2>&1; then
    kill -9 "${pid}" || true
  fi

  # Best-effort cleanup for spawned native provider node processes.
  pkill -f "${ZOMBIENET_DIR}" >/dev/null 2>&1 || true

  rm -f "${PID_FILE}"
  echo "devnet '${PROFILE}' stopped"
}

status_zombienet() {
  if ! is_running; then
    echo "devnet '${PROFILE}': stopped"
    return 0
  fi

  local relay_head
  local para_head
  relay_head="$(rpc_finalized_head "${RELAY_RPC_URL}" || true)"
  para_head="$(rpc_finalized_head "${PARA_RPC_URL}" || true)"

  echo "devnet '${PROFILE}': running (backend=${DEVNET_BACKEND}, pid $(cat "${PID_FILE}"), relay_rpc=${RELAY_RPC_URL}, relay_finalized=${relay_head:-unavailable}, para_rpc=${PARA_RPC_URL}, para_finalized=${para_head:-unavailable})"
}

reset_zombienet() {
  stop_zombienet || true
  rm -f "${LOG_FILE}" "${ZOMBIENET_CONFIG_FILE}"
  rm -rf "${ZOMBIENET_DIR}"
  echo "devnet '${PROFILE}' reset complete"
}

load_profile

case "${COMMAND}" in
  bootstrap)
    require_cmd git
    require_cmd cargo
    bootstrap_template
    ;;
  start)
    require_cmd curl
    case "${DEVNET_BACKEND}" in
      zombienet)
        require_cmd zombienet
        require_cmd polkadot
        require_cmd polkadot-omni-node
        start_zombienet
        ;;
      omni-dev)
        require_cmd cargo
        require_cmd chain-spec-builder
        require_cmd polkadot-omni-node
        start_omni_dev
        ;;
      cargo-node)
        require_cmd cargo
        start_cargo_node
        ;;
      *)
        echo "unsupported DEVNET_BACKEND: ${DEVNET_BACKEND} (expected zombienet|omni-dev|cargo-node)" >&2
        exit 1
        ;;
    esac
    ;;
  stop)
    case "${DEVNET_BACKEND}" in
      zombienet)
        stop_zombienet
        ;;
      omni-dev)
        stop_omni_dev
        ;;
      cargo-node)
        stop_cargo_node
        ;;
      *)
        echo "unsupported DEVNET_BACKEND: ${DEVNET_BACKEND} (expected zombienet|omni-dev|cargo-node)" >&2
        exit 1
        ;;
    esac
    ;;
  status)
    require_cmd curl
    case "${DEVNET_BACKEND}" in
      zombienet)
        status_zombienet
        ;;
      omni-dev)
        status_omni_dev
        ;;
      cargo-node)
        status_cargo_node
        ;;
      *)
        echo "unsupported DEVNET_BACKEND: ${DEVNET_BACKEND} (expected zombienet|omni-dev|cargo-node)" >&2
        exit 1
        ;;
    esac
    ;;
  reset)
    case "${DEVNET_BACKEND}" in
      zombienet)
        reset_zombienet
        ;;
      omni-dev)
        reset_omni_dev
        ;;
      cargo-node)
        reset_cargo_node
        ;;
      *)
        echo "unsupported DEVNET_BACKEND: ${DEVNET_BACKEND} (expected zombienet|omni-dev|cargo-node)" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "unknown command: ${COMMAND}" >&2
    echo "Usage: $0 <bootstrap|start|stop|status|reset> [dev|staging-local]" >&2
    exit 1
    ;;
esac
