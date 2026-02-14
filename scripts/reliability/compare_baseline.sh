#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "usage: $0 <baseline_json> <candidate_json>" >&2
  exit 1
fi

baseline="$1"
candidate="$2"
latency_regression_pct="${LATENCY_REGRESSION_PCT:-20}"
success_drop_allowed="${SUCCESS_RATE_DROP_MAX:-0.5}"

if [[ ! -f "$baseline" ]]; then
  echo "baseline file not found: $baseline" >&2
  exit 1
fi
if [[ ! -f "$candidate" ]]; then
  echo "candidate file not found: $candidate" >&2
  exit 1
fi

scenario_check() {
  local scenario="$1"
  local base_p95 cand_p95 base_success cand_success max_p95 min_success

  base_p95="$(jq -r ".${scenario}.latencyP95Ms" "$baseline")"
  cand_p95="$(jq -r ".${scenario}.latencyP95Ms" "$candidate")"
  base_success="$(jq -r ".${scenario}.successRate" "$baseline")"
  cand_success="$(jq -r ".${scenario}.successRate" "$candidate")"

  max_p95="$(awk -v b="$base_p95" -v p="$latency_regression_pct" 'BEGIN { printf "%.6f", b * (1 + (p / 100)) }')"
  min_success="$(awk -v b="$base_success" -v d="$success_drop_allowed" 'BEGIN { printf "%.6f", b - d }')"

  echo "scenario=${scenario} base_p95=${base_p95} cand_p95=${cand_p95} max_p95=${max_p95}"
  echo "scenario=${scenario} base_success=${base_success} cand_success=${cand_success} min_success=${min_success}"

  awk -v cand="$cand_p95" -v max="$max_p95" 'BEGIN { if (cand > max) exit 1 }' || {
    echo "p95 regression exceeded for ${scenario}" >&2
    exit 1
  }

  awk -v cand="$cand_success" -v min="$min_success" 'BEGIN { if (cand < min) exit 1 }' || {
    echo "success rate regression exceeded for ${scenario}" >&2
    exit 1
  }
}

scenario_check "resolverScenario"
scenario_check "authScenario"

echo "baseline_regression_check=pass"
