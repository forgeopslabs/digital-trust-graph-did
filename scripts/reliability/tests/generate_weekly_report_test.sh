#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/reliability/generate_weekly_report.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

OUTPUT_FILE="${TMP_DIR}/report.md"
OPEN_REGRESSIONS=3 \
RESOLVER_P95_MS=205 \
AUTH_SUCCESS_RATIO=0.998 \
GATEWAY_AVAILABILITY_RATIO=0.9995 \
RELIABILITY_REVIEW_OWNER='@platform-oncall' \
RESOLVER_P95_TREND='250 -> 240 -> 220 -> 205' \
"${SCRIPT}" "2026-W06" "${OUTPUT_FILE}"

test -f "${OUTPUT_FILE}"
grep -q 'Weekly Reliability Report (2026-W06)' "${OUTPUT_FILE}"
grep -q 'Open regressions: 3' "${OUTPUT_FILE}"
grep -q 'Resolver p95 latency: 205 ms' "${OUTPUT_FILE}"
grep -q 'Review owner: @platform-oncall' "${OUTPUT_FILE}"
grep -q 'Resolver p95: 250 -> 240 -> 220 -> 205' "${OUTPUT_FILE}"

echo "generate_weekly_report tests passed"
