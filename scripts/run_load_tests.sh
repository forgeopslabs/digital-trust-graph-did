#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARTIFACT_DIR="${ROOT_DIR}/docs/runbooks/load-test-artifacts"
TIMESTAMP="${LOAD_TEST_TIMESTAMP:-$(date -u +%Y%m%dT%H%M%SZ)}"
RESOLVER_PORT="${RESOLVER_PORT:-18081}"
OIDC_PORT="${OIDC_PORT:-18082}"
CONCURRENCY="${CONCURRENCY:-25}"
ITERATIONS="${ITERATIONS:-250}"
RATE_LIMIT_WINDOW_SECONDS="${RATE_LIMIT_WINDOW_SECONDS:-60}"
RATE_LIMIT_MAX_REQUESTS="${RATE_LIMIT_MAX_REQUESTS:-10000}"

RESOLVER_BASE_URL="http://127.0.0.1:${RESOLVER_PORT}"
OIDC_BASE_URL="http://127.0.0.1:${OIDC_PORT}"

RESOLVER_LOG="${ARTIFACT_DIR}/resolver-${TIMESTAMP}.log"
OIDC_LOG="${ARTIFACT_DIR}/oidc-${TIMESTAMP}.log"
RESULT_FILE="${ARTIFACT_DIR}/load-baseline-${TIMESTAMP}.json"
LATEST_RESULT_FILE="${ROOT_DIR}/docs/runbooks/load-test-baseline.latest.json"

mkdir -p "${ARTIFACT_DIR}"

wait_for_health() {
  local endpoint="$1"
  local label="$2"

  for _ in $(seq 1 60); do
    if curl -sS "${endpoint}" >/dev/null 2>&1; then
      echo "${label} healthy at ${endpoint}"
      return 0
    fi
    sleep 1
  done

  echo "${label} failed health check at ${endpoint}" >&2
  return 1
}

cleanup() {
  if [[ -n "${OIDC_PID:-}" ]] && kill -0 "${OIDC_PID}" >/dev/null 2>&1; then
    kill "${OIDC_PID}" >/dev/null 2>&1 || true
  fi

  if [[ -n "${RESOLVER_PID:-}" ]] && kill -0 "${RESOLVER_PID}" >/dev/null 2>&1; then
    kill "${RESOLVER_PID}" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

(
  cd "${ROOT_DIR}"
  PORT="${RESOLVER_PORT}" \
  RATE_LIMIT_WINDOW_SECONDS="${RATE_LIMIT_WINDOW_SECONDS}" \
  RATE_LIMIT_MAX_REQUESTS="${RATE_LIMIT_MAX_REQUESTS}" \
  cargo run -p resolver-service >"${RESOLVER_LOG}" 2>&1
) &
RESOLVER_PID="$!"
wait_for_health "${RESOLVER_BASE_URL}/healthz" "resolver-service"

(
  cd "${ROOT_DIR}"
  PORT="${OIDC_PORT}" \
  RESOLVER_BASE_URL="${RESOLVER_BASE_URL}" \
  RATE_LIMIT_WINDOW_SECONDS="${RATE_LIMIT_WINDOW_SECONDS}" \
  RATE_LIMIT_MAX_REQUESTS="${RATE_LIMIT_MAX_REQUESTS}" \
  cargo run -p oidc-bridge-service >"${OIDC_LOG}" 2>&1
) &
OIDC_PID="$!"
wait_for_health "${OIDC_BASE_URL}/healthz" "oidc-bridge-service"

(
  cd "${ROOT_DIR}"
  RESOLVER_BASE_URL="${RESOLVER_BASE_URL}" \
  OIDC_BASE_URL="${OIDC_BASE_URL}" \
  cargo run -p oidc-bridge-service --example load_test_baseline -- \
    --concurrency "${CONCURRENCY}" \
    --iterations "${ITERATIONS}"
) >"${RESULT_FILE}"

cp "${RESULT_FILE}" "${LATEST_RESULT_FILE}"

echo "Load-test baseline written: ${RESULT_FILE}"
echo "Latest baseline mirror: ${LATEST_RESULT_FILE}"
echo "RESULT_FILE=${RESULT_FILE}"
