#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/interop/run_oidc4_ui_demo.sh"

if ! command -v python3 >/dev/null 2>&1; then
  echo "skipping run_oidc4_ui_demo test: python3 not found"
  exit 0
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

BASE_PORT="$((20000 + RANDOM % 2000))"
RESOLVER_PORT="${BASE_PORT}"
OIDC_PORT="$((BASE_PORT + 1))"
GATEWAY_PORT="$((BASE_PORT + 2))"
APP_PORT="$((BASE_PORT + 3))"

export OIDC4_UI_DEMO_STATE_DIR="${TMP_DIR}/state"
export OIDC4_UI_DEMO_SKIP_INSTALL=1
export OIDC4_UI_DEMO_SKIP_KEYGEN=1
export OIDC4_UI_DEMO_SKIP_CONTRACT_CHECK=1

export RESOLVER_START_CMD="python3 -m http.server ${RESOLVER_PORT}"
export OIDC_START_CMD="python3 -m http.server ${OIDC_PORT}"
export GATEWAY_START_CMD="python3 -m http.server ${GATEWAY_PORT}"
export SAMPLE_APP_START_CMD="python3 -m http.server ${APP_PORT}"

export RESOLVER_HEALTH_URL="http://127.0.0.1:${RESOLVER_PORT}/"
export OIDC_HEALTH_URL="http://127.0.0.1:${OIDC_PORT}/"
export GATEWAY_HEALTH_URL="http://127.0.0.1:${GATEWAY_PORT}/"
export SAMPLE_APP_HEALTH_URL="http://127.0.0.1:${APP_PORT}/"

"${SCRIPT}" start >/dev/null

for service in resolver oidc gateway sample-app; do
  if [[ ! -f "${OIDC4_UI_DEMO_STATE_DIR}/pids/${service}.pid" ]]; then
    echo "expected pid file for ${service}" >&2
    exit 1
  fi
done

status_output="$("${SCRIPT}" status)"
if ! grep -q "running" <<<"${status_output}"; then
  echo "expected running services in status output" >&2
  echo "${status_output}" >&2
  exit 1
fi

"${SCRIPT}" logs >/dev/null
"${SCRIPT}" stop >/dev/null

for service in resolver oidc gateway sample-app; do
  if [[ -f "${OIDC4_UI_DEMO_STATE_DIR}/pids/${service}.pid" ]]; then
    echo "expected pid file to be removed for ${service}" >&2
    exit 1
  fi
done

echo "run_oidc4_ui_demo tests passed"
