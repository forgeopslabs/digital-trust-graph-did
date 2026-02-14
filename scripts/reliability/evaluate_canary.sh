#!/usr/bin/env bash
set -euo pipefail

error_rate="${1:-0}"
latency_p95_ms="${2:-0}"
rate_limit_ratio="${3:-0}"

max_error_rate="${CANARY_MAX_ERROR_RATE:-0.01}"
max_latency_p95_ms="${CANARY_MAX_LATENCY_P95_MS:-300}"
max_rate_limit_ratio="${CANARY_MAX_429_RATIO:-0.10}"

awk -v v="$error_rate" -v max="$max_error_rate" 'BEGIN { if (v > max) exit 1 }' || {
  echo "canary error_rate threshold exceeded: ${error_rate} > ${max_error_rate}" >&2
  exit 1
}

awk -v v="$latency_p95_ms" -v max="$max_latency_p95_ms" 'BEGIN { if (v > max) exit 1 }' || {
  echo "canary latency threshold exceeded: ${latency_p95_ms} > ${max_latency_p95_ms}" >&2
  exit 1
}

awk -v v="$rate_limit_ratio" -v max="$max_rate_limit_ratio" 'BEGIN { if (v > max) exit 1 }' || {
  echo "canary 429 ratio threshold exceeded: ${rate_limit_ratio} > ${max_rate_limit_ratio}" >&2
  exit 1
}

echo "canary_evaluation=pass"
