#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"

echo "Running HA state backend outage fail-closed tests..."
cargo test -p oidc-bridge-service redis_auth_state_store_outage_fails_closed --locked
cargo test -p api-gateway redis_abuse_store_outage_fails_closed --locked

if [[ -n "${TEST_REDIS_URL:-}" ]]; then
  echo "Running HA state backend multi-replica correctness tests against ${TEST_REDIS_URL}..."
  cargo test -p oidc-bridge-service redis_auth_state_enforces_one_time_use_across_replicas --locked
  cargo test -p api-gateway redis_abuse_limits_are_consistent_across_replicas --locked
else
  echo "Skipping redis multi-replica tests (set TEST_REDIS_URL to enable)."
fi

echo "HA state backend test suite completed."
