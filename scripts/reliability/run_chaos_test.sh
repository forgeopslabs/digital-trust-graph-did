#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN_DIR="${ROOT_DIR}/target/debug"
ARTIFACT_DIR="${ROOT_DIR}/artifacts/reliability"
TIMESTAMP="${CHAOS_TIMESTAMP:-$(date -u +%Y%m%dT%H%M%SZ)}"

RESOLVER_PORT="${RESOLVER_PORT:-19081}"
OIDC_PORT="${OIDC_PORT:-19082}"
GATEWAY_PORT="${GATEWAY_PORT:-19080}"

RESOLVER_BASE_URL="http://127.0.0.1:${RESOLVER_PORT}"
OIDC_BASE_URL="http://127.0.0.1:${OIDC_PORT}"
GATEWAY_BASE_URL="http://127.0.0.1:${GATEWAY_PORT}"

mkdir -p "$ARTIFACT_DIR"
REPORT_FILE="${ARTIFACT_DIR}/chaos-${TIMESTAMP}.json"
RESOLVER_LOG="${ARTIFACT_DIR}/chaos-resolver-${TIMESTAMP}.log"
OIDC_LOG="${ARTIFACT_DIR}/chaos-oidc-${TIMESTAMP}.log"
GATEWAY_LOG="${ARTIFACT_DIR}/chaos-gateway-${TIMESTAMP}.log"
VC_LOG="${ARTIFACT_DIR}/chaos-vc-${TIMESTAMP}.log"

wait_for_status() {
  local endpoint="$1"
  local expect_codes="$2"
  local timeout_seconds="$3"
  local start
  start="$(date +%s)"

  while true; do
    local code
    code="$(curl -s -o /dev/null -w '%{http_code}' "$endpoint" || true)"
    if [[ "$code" =~ ^(${expect_codes})$ ]]; then
      return 0
    fi

    if (( $(date +%s) - start >= timeout_seconds )); then
      echo "timeout waiting for $endpoint to return ${expect_codes} (last=$code)" >&2
      return 1
    fi
    sleep 1
  done
}

cleanup() {
  for pid_var in GATEWAY_PID OIDC_PID RESOLVER_PID VC_PID; do
    local pid="${!pid_var:-}"
    if [[ -n "$pid" ]] && kill -0 "$pid" >/dev/null 2>&1; then
      kill "$pid" >/dev/null 2>&1 || true
    fi
  done
}
trap cleanup EXIT

(
  cd "$ROOT_DIR"
  cargo build -p resolver-service -p oidc-bridge-service -p vc-service -p api-gateway >/dev/null
)

(
  cd "$ROOT_DIR"
  PORT="$RESOLVER_PORT" RATE_LIMIT_MAX_REQUESTS=10000 exec "$BIN_DIR/resolver-service" >"$RESOLVER_LOG" 2>&1
) &
RESOLVER_PID="$!"
wait_for_status "${RESOLVER_BASE_URL}/healthz" "200" 60

(
  cd "$ROOT_DIR"
  PORT="$OIDC_PORT" RESOLVER_BASE_URL="$RESOLVER_BASE_URL" RATE_LIMIT_MAX_REQUESTS=10000 exec "$BIN_DIR/oidc-bridge-service" >"$OIDC_LOG" 2>&1
) &
OIDC_PID="$!"
wait_for_status "${OIDC_BASE_URL}/healthz" "200" 60

(
  cd "$ROOT_DIR"
  PORT=19083 RESOLVER_BASE_URL="$RESOLVER_BASE_URL" exec "$BIN_DIR/vc-service" >"$VC_LOG" 2>&1
) &
VC_PID="$!"
wait_for_status "http://127.0.0.1:19083/healthz" "200" 60

(
  cd "$ROOT_DIR"
  PORT="$GATEWAY_PORT" RESOLVER_BASE_URL="$RESOLVER_BASE_URL" OIDC_BASE_URL="$OIDC_BASE_URL" VC_BASE_URL="http://127.0.0.1:19083" exec "$BIN_DIR/api-gateway" >"$GATEWAY_LOG" 2>&1
) &
GATEWAY_PID="$!"
wait_for_status "${GATEWAY_BASE_URL}/readyz" "200" 60

if [[ -n "${RESOLVER_PID:-}" ]] && kill -0 "$RESOLVER_PID" >/dev/null 2>&1; then
  kill "$RESOLVER_PID"
else
  echo "resolver process already stopped before chaos kill step" >&2
fi
wait_for_status "${GATEWAY_BASE_URL}/readyz" "502|503" 30

(
  cd "$ROOT_DIR"
  PORT="$RESOLVER_PORT" RATE_LIMIT_MAX_REQUESTS=10000 exec "$BIN_DIR/resolver-service" >"$RESOLVER_LOG" 2>&1
) &
RESOLVER_PID="$!"
wait_for_status "${RESOLVER_BASE_URL}/healthz" "200" 60
wait_for_status "${GATEWAY_BASE_URL}/readyz" "200" 60

cat > "$REPORT_FILE" <<JSON
{
  "timestamp": "${TIMESTAMP}",
  "result": "pass",
  "scenario": "resolver_outage_recovery",
  "gatewayReadyAfterOutage": true,
  "gatewayRecoveredAfterResolverRestart": true
}
JSON

echo "chaos_report_file=${REPORT_FILE}"
