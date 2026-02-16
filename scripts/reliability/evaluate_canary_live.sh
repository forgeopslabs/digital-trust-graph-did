#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
EVALUATE_SCRIPT="${ROOT_DIR}/scripts/reliability/evaluate_canary.sh"
metrics_window="${CANARY_METRICS_WINDOW:-10m}"
service_label="${CANARY_SERVICE_LABEL:-gateway}"

is_number() {
  awk -v value="$1" 'BEGIN {
    if (value ~ /^-?[0-9]+([.][0-9]+)?([eE][-+]?[0-9]+)?$/) {
      exit 0
    }
    exit 1
  }'
}

if [[ -n "${PROMETHEUS_QUERY_STUB_FILE:-}" ]]; then
  if [[ ! -f "${PROMETHEUS_QUERY_STUB_FILE}" ]]; then
    echo "PROMETHEUS_QUERY_STUB_FILE not found: ${PROMETHEUS_QUERY_STUB_FILE}" >&2
    exit 1
  fi
  if ! command -v jq >/dev/null 2>&1; then
    echo "jq is required for stub mode" >&2
    exit 1
  fi
  error_rate="$(jq -r '.error_rate' "${PROMETHEUS_QUERY_STUB_FILE}")"
  latency_p95_ms="$(jq -r '.latency_p95_ms' "${PROMETHEUS_QUERY_STUB_FILE}")"
  rate_limit_ratio="$(jq -r '.rate_limit_ratio' "${PROMETHEUS_QUERY_STUB_FILE}")"
  for metric in "${error_rate}" "${latency_p95_ms}" "${rate_limit_ratio}"; do
    if ! is_number "${metric}"; then
      echo "received non-numeric metric value from canary stub: ${metric}" >&2
      exit 1
    fi
  done
  "${EVALUATE_SCRIPT}" "${error_rate}" "${latency_p95_ms}" "${rate_limit_ratio}"
  exit 0
fi

if [[ -z "${PROMETHEUS_URL:-}" ]]; then
  echo "PROMETHEUS_URL is required (or use PROMETHEUS_QUERY_STUB_FILE)" >&2
  exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi

query_prom() {
  local query="$1"
  local auth_header=()
  if [[ -n "${PROMETHEUS_AUTH_TOKEN:-}" ]]; then
    auth_header=(-H "Authorization: Bearer ${PROMETHEUS_AUTH_TOKEN}")
  fi
  curl -sS "${auth_header[@]}" -G "${PROMETHEUS_URL%/}/api/v1/query" \
    --data-urlencode "query=${query}" \
    | jq -r '.data.result[0].value[1] // "0"'
}

error_rate_query="sum(rate(http_requests_total{service=\"${service_label}\",status=~\"5..\"}[${metrics_window}])) / clamp_min(sum(rate(http_requests_total{service=\"${service_label}\"}[${metrics_window}])), 1)"
latency_query="histogram_quantile(0.95, sum(rate(http_request_duration_ms_bucket{service=\"${service_label}\"}[${metrics_window}])) by (le))"
rate_limit_ratio_query="sum(rate(http_requests_total{service=\"${service_label}\",status=\"429\"}[${metrics_window}])) / clamp_min(sum(rate(http_requests_total{service=\"${service_label}\"}[${metrics_window}])), 1)"

error_rate="$(query_prom "${error_rate_query}")"
latency_p95_ms="$(query_prom "${latency_query}")"
rate_limit_ratio="$(query_prom "${rate_limit_ratio_query}")"

for metric in "${error_rate}" "${latency_p95_ms}" "${rate_limit_ratio}"; do
  if ! is_number "${metric}"; then
    echo "received non-numeric metric value from Prometheus: ${metric}" >&2
    exit 1
  fi
done

echo "canary live metrics window=${metrics_window} service=${service_label}: error_rate=${error_rate} latency_p95_ms=${latency_p95_ms} rate_limit_ratio=${rate_limit_ratio}"
"${EVALUATE_SCRIPT}" "${error_rate}" "${latency_p95_ms}" "${rate_limit_ratio}"
