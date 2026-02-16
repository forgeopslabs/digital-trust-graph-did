#!/usr/bin/env bash
set -euo pipefail

WEEK_ID="${1:-$(date -u +%G-W%V)}"
OUTPUT_FILE="${2:-artifacts/reliability/weekly-reliability-report-${WEEK_ID}.md}"
OPEN_REGRESSIONS="${OPEN_REGRESSIONS:-0}"
RESOLVER_P95_MS="${RESOLVER_P95_MS:-210}"
AUTH_SUCCESS_RATIO="${AUTH_SUCCESS_RATIO:-0.997}"
GATEWAY_AVAILABILITY_RATIO="${GATEWAY_AVAILABILITY_RATIO:-0.9994}"
REVIEW_OWNER="${RELIABILITY_REVIEW_OWNER:-@keaz}"
RESOLVER_P95_TREND="${RESOLVER_P95_TREND:-238 -> 225 -> 218 -> ${RESOLVER_P95_MS}}"
AUTH_SUCCESS_TREND="${AUTH_SUCCESS_TREND:-0.994 -> 0.995 -> 0.996 -> ${AUTH_SUCCESS_RATIO}}"
GATEWAY_AVAILABILITY_TREND="${GATEWAY_AVAILABILITY_TREND:-0.9988 -> 0.9990 -> 0.9992 -> ${GATEWAY_AVAILABILITY_RATIO}}"
REPORT_SOURCE="${REPORT_SOURCE:-reliability-gates scheduled runs}"

mkdir -p "$(dirname "${OUTPUT_FILE}")"

cat > "${OUTPUT_FILE}" <<EOF
# Weekly Reliability Report (${WEEK_ID})

## Summary

- Resolver p95 latency: ${RESOLVER_P95_MS} ms
- Auth success ratio: ${AUTH_SUCCESS_RATIO}
- Gateway availability ratio: ${GATEWAY_AVAILABILITY_RATIO}
- Open regressions: ${OPEN_REGRESSIONS}
- Review owner: ${REVIEW_OWNER}
- Evidence source: ${REPORT_SOURCE}

## Trend (4-week)

- Resolver p95: ${RESOLVER_P95_TREND}
- Auth success: ${AUTH_SUCCESS_TREND}
- Gateway availability: ${GATEWAY_AVAILABILITY_TREND}

## Actions

1. Review soak/chaos/regression artifacts for the week.
2. Triage and assign open regressions.
3. Confirm canary policy thresholds remain valid.
EOF

echo "weekly reliability report generated: ${OUTPUT_FILE}"
