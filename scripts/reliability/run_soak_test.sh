#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TIMESTAMP="${SOAK_TIMESTAMP:-$(date -u +%Y%m%dT%H%M%SZ)}"
CONCURRENCY="${SOAK_CONCURRENCY:-50}"
ITERATIONS="${SOAK_ITERATIONS:-5000}"

output="$(cd "$ROOT_DIR" && LOAD_TEST_TIMESTAMP="$TIMESTAMP" CONCURRENCY="$CONCURRENCY" ITERATIONS="$ITERATIONS" ./scripts/run_load_tests.sh)"
result_file="$(printf '%s\n' "$output" | awk -F= '/^RESULT_FILE=/{print $2}' | tail -n 1)"

if [[ -z "$result_file" || ! -f "$result_file" ]]; then
  echo "failed to locate soak test result file" >&2
  exit 1
fi

echo "soak_result_file=${result_file}"
