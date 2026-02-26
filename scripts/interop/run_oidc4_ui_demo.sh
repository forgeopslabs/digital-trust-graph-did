#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
STATE_DIR="${OIDC4_UI_DEMO_STATE_DIR:-${ROOT_DIR}/.local/oidc4-ui-demo}"
PID_DIR="${STATE_DIR}/pids"
LOG_DIR="${STATE_DIR}/logs"

RESOLVER_BASE_URL="${RESOLVER_BASE_URL:-http://127.0.0.1:8081}"
OIDC_BASE_URL="${OIDC_BASE_URL:-http://127.0.0.1:8082}"
GATEWAY_BASE_URL="${GATEWAY_BASE_URL:-http://127.0.0.1:8080}"
VC_BASE_URL="${VC_BASE_URL:-http://127.0.0.1:8083}"

SAMPLE_APP_HOST="${SAMPLE_APP_HOST:-127.0.0.1}"
SAMPLE_APP_PORT="${SAMPLE_APP_PORT:-3000}"
SAMPLE_APP_BASE_URL="http://${SAMPLE_APP_HOST}:${SAMPLE_APP_PORT}"

SIGNING_KEY_PATH="${SIGNING_KEY_PATH:-${ROOT_DIR}/.local/keys/alice/did_ed25519_private.pem}"

RESOLVER_HEALTH_URL="${RESOLVER_HEALTH_URL:-${RESOLVER_BASE_URL}/readyz}"
OIDC_HEALTH_URL="${OIDC_HEALTH_URL:-${OIDC_BASE_URL}/readyz}"
GATEWAY_HEALTH_URL="${GATEWAY_HEALTH_URL:-${GATEWAY_BASE_URL}/readyz}"
SAMPLE_APP_HEALTH_URL="${SAMPLE_APP_HEALTH_URL:-${SAMPLE_APP_BASE_URL}/api/config}"
GATEWAY_OIDC4VP_METADATA_URL="${GATEWAY_OIDC4VP_METADATA_URL:-${GATEWAY_BASE_URL}/v1/auth/oidc4vp/metadata}"
GATEWAY_OIDC4VCI_METADATA_URL="${GATEWAY_OIDC4VCI_METADATA_URL:-${GATEWAY_BASE_URL}/v1/auth/oidc4vci/metadata}"

service_pid_file() {
  local name="$1"
  printf '%s/%s.pid' "${PID_DIR}" "${name}"
}

service_log_file() {
  local name="$1"
  printf '%s/%s.log' "${LOG_DIR}" "${name}"
}

ensure_command() {
  local name="$1"
  if ! command -v "${name}" >/dev/null 2>&1; then
    echo "missing required command: ${name}" >&2
    exit 1
  fi
}

command_contains_word() {
  local command_text="$1"
  local word="$2"
  [[ " ${command_text} " == *" ${word} "* ]]
}

ensure_deps_for_command() {
  local command_text="$1"
  if command_contains_word "${command_text}" "cargo"; then
    ensure_command cargo
  fi
  if command_contains_word "${command_text}" "pnpm"; then
    ensure_command pnpm
  fi
  if command_contains_word "${command_text}" "python3"; then
    ensure_command python3
  fi
}

pid_is_running() {
  local pid="$1"
  kill -0 "${pid}" >/dev/null 2>&1
}

read_pid() {
  local pid_file="$1"
  if [[ ! -f "${pid_file}" ]]; then
    return 1
  fi
  local pid
  pid="$(tr -d '[:space:]' <"${pid_file}")"
  if [[ -z "${pid}" ]]; then
    return 1
  fi
  printf '%s' "${pid}"
}

service_running() {
  local service_name="$1"
  local pid_file
  pid_file="$(service_pid_file "${service_name}")"
  local pid
  pid="$(read_pid "${pid_file}")" || return 1
  pid_is_running "${pid}"
}

wait_for_health() {
  local name="$1"
  local url="$2"
  local max_attempts="${3:-60}"

  local attempt=1
  until curl -fsS --max-time 2 "${url}" >/dev/null 2>&1; do
    if (( attempt >= max_attempts )); then
      echo "health check failed for ${name} at ${url}" >&2
      return 1
    fi
    sleep 1
    attempt=$((attempt + 1))
  done
}

validate_gateway_oidc4_routes() {
  if [[ "${OIDC4_UI_DEMO_SKIP_CONTRACT_CHECK:-0}" == "1" ]]; then
    return 0
  fi

  if ! curl -fsS --max-time 3 "${GATEWAY_OIDC4VP_METADATA_URL}" >/dev/null 2>&1; then
    echo "gateway OIDC4VP metadata route check failed: ${GATEWAY_OIDC4VP_METADATA_URL}" >&2
    echo "this usually means an outdated/stale api-gateway process is running without OIDC4 routes." >&2
    return 1
  fi

  if ! curl -fsS --max-time 3 "${GATEWAY_OIDC4VCI_METADATA_URL}" >/dev/null 2>&1; then
    echo "gateway OIDC4VCI metadata route check failed: ${GATEWAY_OIDC4VCI_METADATA_URL}" >&2
    echo "this usually means an outdated/stale api-gateway process is running without OIDC4 routes." >&2
    return 1
  fi
}

start_service() {
  local service_name="$1"
  local command_text="$2"
  local health_url="$3"

  local pid_file log_file
  pid_file="$(service_pid_file "${service_name}")"
  log_file="$(service_log_file "${service_name}")"

  if service_running "${service_name}"; then
    local pid
    pid="$(read_pid "${pid_file}")"
    echo "${service_name}: already running (pid=${pid})"
    return 0
  fi

  echo "starting ${service_name}..."
  nohup bash -lc "${command_text}" >"${log_file}" 2>&1 &
  local pid=$!
  printf '%s\n' "${pid}" >"${pid_file}"

  if ! wait_for_health "${service_name}" "${health_url}" 90; then
    echo "${service_name} failed to become healthy. recent logs:" >&2
    tail -n 40 "${log_file}" >&2 || true
    return 1
  fi
  echo "${service_name}: healthy (pid=${pid})"
}

stop_service() {
  local service_name="$1"
  local pid_file
  pid_file="$(service_pid_file "${service_name}")"
  local pid
  pid="$(read_pid "${pid_file}")" || {
    echo "${service_name}: not running"
    return 0
  }

  if ! pid_is_running "${pid}"; then
    rm -f "${pid_file}"
    echo "${service_name}: stale pid removed (${pid})"
    return 0
  fi

  echo "stopping ${service_name} (pid=${pid})..."
  kill "${pid}" >/dev/null 2>&1 || true
  for _ in {1..20}; do
    if ! pid_is_running "${pid}"; then
      rm -f "${pid_file}"
      echo "${service_name}: stopped"
      return 0
    fi
    sleep 0.5
  done

  echo "${service_name}: did not stop gracefully, sending SIGKILL"
  kill -9 "${pid}" >/dev/null 2>&1 || true
  rm -f "${pid_file}"
}

print_status_line() {
  local service_name="$1"
  local health_url="$2"
  local pid_file
  pid_file="$(service_pid_file "${service_name}")"
  local pid
  pid="$(read_pid "${pid_file}" || true)"

  local process_state="stopped"
  if [[ -n "${pid}" ]] && pid_is_running "${pid}"; then
    process_state="running (pid=${pid})"
  fi

  local health_state="unhealthy"
  if curl -fsS --max-time 2 "${health_url}" >/dev/null 2>&1; then
    health_state="healthy"
  fi

  printf '%-12s  %-20s  %s\n' "${service_name}" "${process_state}" "${health_state}"
}

default_resolver_command() {
  printf 'cd %q && RESOLVER_BACKEND=%q CHAIN_WS_URL=%q cargo run -p resolver-service' \
    "${ROOT_DIR}" "${RESOLVER_BACKEND:-chain}" "${CHAIN_WS_URL:-ws://127.0.0.1:9944}"
}

default_oidc_command() {
  printf 'cd %q && RESOLVER_BASE_URL=%q OIDC_AUTH_STATE_BACKEND=%q cargo run -p oidc-bridge-service' \
    "${ROOT_DIR}" "${RESOLVER_BASE_URL}" "${OIDC_AUTH_STATE_BACKEND:-memory}"
}

default_gateway_command() {
  printf 'cd %q && RESOLVER_BASE_URL=%q OIDC_BASE_URL=%q VC_BASE_URL=%q ABUSE_LIMIT_BACKEND=%q cargo run -p api-gateway' \
    "${ROOT_DIR}" "${RESOLVER_BASE_URL}" "${OIDC_BASE_URL}" "${VC_BASE_URL}" "${ABUSE_LIMIT_BACKEND:-memory}"
}

default_sample_app_command() {
  printf 'cd %q && SAMPLE_APP_HOST=%q SAMPLE_APP_PORT=%q GATEWAY_BASE_URL=%q RESOLVER_BASE_URL=%q OIDC_ISSUER=%q SIGNING_KEY_PATH=%q pnpm --dir apps/sample-rp-wallet start' \
    "${ROOT_DIR}" "${SAMPLE_APP_HOST}" "${SAMPLE_APP_PORT}" "${GATEWAY_BASE_URL}" "${RESOLVER_BASE_URL}" "${OIDC_BASE_URL}" "${SIGNING_KEY_PATH}"
}

start_demo() {
  ensure_command curl

  local resolver_cmd oidc_cmd gateway_cmd sample_app_cmd
  resolver_cmd="${RESOLVER_START_CMD:-$(default_resolver_command)}"
  oidc_cmd="${OIDC_START_CMD:-$(default_oidc_command)}"
  gateway_cmd="${GATEWAY_START_CMD:-$(default_gateway_command)}"
  sample_app_cmd="${SAMPLE_APP_START_CMD:-$(default_sample_app_command)}"

  ensure_deps_for_command "${resolver_cmd}"
  ensure_deps_for_command "${oidc_cmd}"
  ensure_deps_for_command "${gateway_cmd}"
  ensure_deps_for_command "${sample_app_cmd}"

  if [[ "${OIDC4_UI_DEMO_SKIP_KEYGEN:-0}" != "1" ]]; then
    ensure_command openssl
  fi

  mkdir -p "${PID_DIR}" "${LOG_DIR}" "$(dirname "${SIGNING_KEY_PATH}")"

  if [[ "${OIDC4_UI_DEMO_SKIP_KEYGEN:-0}" != "1" && ! -f "${SIGNING_KEY_PATH}" ]]; then
    echo "generating local Ed25519 signing key at ${SIGNING_KEY_PATH}"
    openssl genpkey -algorithm Ed25519 -out "${SIGNING_KEY_PATH}"
  fi

  if [[ "${OIDC4_UI_DEMO_SKIP_INSTALL:-0}" != "1" ]]; then
    ensure_command pnpm
    echo "installing sample app dependencies..."
    pnpm --dir "${ROOT_DIR}/apps/sample-rp-wallet" install --frozen-lockfile
  fi

  start_service resolver "${resolver_cmd}" "${RESOLVER_HEALTH_URL}"
  start_service oidc "${oidc_cmd}" "${OIDC_HEALTH_URL}"
  start_service gateway "${gateway_cmd}" "${GATEWAY_HEALTH_URL}"
  validate_gateway_oidc4_routes
  start_service sample-app "${sample_app_cmd}" "${SAMPLE_APP_HEALTH_URL}"

  cat <<EOF

OIDC4 UI demo stack is running.

UI:
  ${SAMPLE_APP_BASE_URL}

Recommended first run in UI:
  1) Full Demo (Setup DID + OIDC4VP/OIDC4VCI + Legacy DID-auth)
  2) Stack Health
  3) Show Config

Useful commands:
  $(basename "$0") status
  $(basename "$0") logs
  $(basename "$0") stop
EOF
}

stop_demo() {
  stop_service sample-app
  stop_service gateway
  stop_service oidc
  stop_service resolver
}

status_demo() {
  mkdir -p "${PID_DIR}" "${LOG_DIR}"
  printf '%-12s  %-20s  %s\n' "service" "process" "health"
  printf '%-12s  %-20s  %s\n' "-------" "-------" "------"
  print_status_line resolver "${RESOLVER_HEALTH_URL}"
  print_status_line oidc "${OIDC_HEALTH_URL}"
  print_status_line gateway "${GATEWAY_HEALTH_URL}"
  print_status_line sample-app "${SAMPLE_APP_HEALTH_URL}"
}

logs_demo() {
  mkdir -p "${LOG_DIR}"
  echo "log directory: ${LOG_DIR}"
  for service in resolver oidc gateway sample-app; do
    local_log_file="$(service_log_file "${service}")"
    if [[ -f "${local_log_file}" ]]; then
      echo "  ${service}: ${local_log_file}"
    else
      echo "  ${service}: (no log yet)"
    fi
  done
}

usage() {
  cat <<EOF
Usage: $(basename "$0") <start|stop|status|restart|logs>

Commands:
  start    Start resolver, oidc-bridge, api-gateway, and sample UI app.
  stop     Stop all demo processes started by this script.
  status   Show process and health status.
  restart  Stop then start the stack.
  logs     Show log file locations.

Environment overrides:
  OIDC4_UI_DEMO_STATE_DIR
  RESOLVER_BASE_URL, OIDC_BASE_URL, GATEWAY_BASE_URL, VC_BASE_URL
  SAMPLE_APP_HOST, SAMPLE_APP_PORT, SIGNING_KEY_PATH
  RESOLVER_START_CMD, OIDC_START_CMD, GATEWAY_START_CMD, SAMPLE_APP_START_CMD
  RESOLVER_HEALTH_URL, OIDC_HEALTH_URL, GATEWAY_HEALTH_URL, SAMPLE_APP_HEALTH_URL
  GATEWAY_OIDC4VP_METADATA_URL, GATEWAY_OIDC4VCI_METADATA_URL
  OIDC4_UI_DEMO_SKIP_INSTALL=1
  OIDC4_UI_DEMO_SKIP_KEYGEN=1
  OIDC4_UI_DEMO_SKIP_CONTRACT_CHECK=1
EOF
}

main() {
  local action="${1:-}"
  case "${action}" in
    start)
      start_demo
      ;;
    stop)
      stop_demo
      ;;
    status)
      status_demo
      ;;
    restart)
      stop_demo
      start_demo
      ;;
    logs)
      logs_demo
      ;;
    *)
      usage
      exit 1
      ;;
  esac
}

main "$@"
