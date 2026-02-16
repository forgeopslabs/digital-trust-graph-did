#!/usr/bin/env bash
set -euo pipefail

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi

repo="${RELIABILITY_REPO:-${GITHUB_REPOSITORY:-}}"
branch="${RELIABILITY_REQUIRED_BRANCH:-main}"
workflow_file="${RELIABILITY_WORKFLOW_FILE:-reliability-gates.yml}"
max_age_hours="${MAX_RELIABILITY_RUN_AGE_HOURS:-24}"
api_url="${GITHUB_API_URL:-https://api.github.com}"
token="${GITHUB_TOKEN:-${GH_TOKEN:-}}"

if [[ -z "${repo}" ]]; then
  echo "RELIABILITY_REPO or GITHUB_REPOSITORY must be set" >&2
  exit 1
fi

if [[ ! "${max_age_hours}" =~ ^[0-9]+$ ]]; then
  echo "MAX_RELIABILITY_RUN_AGE_HOURS must be an integer" >&2
  exit 1
fi

if [[ -z "${RELIABILITY_RUNS_STUB_FILE:-}" ]] && [[ -z "${token}" ]]; then
  echo "GITHUB_TOKEN (or GH_TOKEN) is required when stub files are not provided" >&2
  exit 1
fi

iso_to_epoch() {
  local iso="$1"
  if date -u -d "${iso}" +%s >/dev/null 2>&1; then
    date -u -d "${iso}" +%s
    return
  fi
  date -u -j -f "%Y-%m-%dT%H:%M:%SZ" "${iso}" "+%s"
}

fetch_json() {
  local url="$1"
  local auth=()
  if [[ -n "${token}" ]]; then
    auth=(-H "Authorization: Bearer ${token}")
  fi
  curl -fsSL \
    -H "Accept: application/vnd.github+json" \
    "${auth[@]}" \
    "${url}"
}

if [[ -n "${RELIABILITY_RUNS_STUB_FILE:-}" ]]; then
  runs_json="$(cat "${RELIABILITY_RUNS_STUB_FILE}")"
else
  runs_url="${api_url%/}/repos/${repo}/actions/workflows/${workflow_file}/runs?branch=${branch}&status=completed&per_page=20"
  runs_json="$(fetch_json "${runs_url}")"
fi

run_id="$(printf '%s' "${runs_json}" | jq -r '.workflow_runs[0].id // empty')"
run_conclusion="$(printf '%s' "${runs_json}" | jq -r '.workflow_runs[0].conclusion // empty')"
run_created_at="$(printf '%s' "${runs_json}" | jq -r '.workflow_runs[0].created_at // empty')"

if [[ -z "${run_id}" || -z "${run_conclusion}" || -z "${run_created_at}" ]]; then
  echo "no completed reliability run metadata found for workflow ${workflow_file} on branch ${branch}" >&2
  exit 1
fi

if [[ "${run_conclusion}" != "success" ]]; then
  echo "latest reliability run is not successful: run_id=${run_id} conclusion=${run_conclusion}" >&2
  exit 1
fi

run_epoch="$(iso_to_epoch "${run_created_at}")"
now_epoch="$(date -u +%s)"
age_seconds=$(( now_epoch - run_epoch ))
if (( age_seconds < 0 )); then
  age_seconds=0
fi
max_age_seconds=$(( max_age_hours * 3600 ))
if (( age_seconds > max_age_seconds )); then
  echo "latest reliability run is stale: age_seconds=${age_seconds} max_allowed=${max_age_seconds}" >&2
  exit 1
fi

if [[ -n "${RELIABILITY_JOBS_STUB_FILE:-}" ]]; then
  jobs_json="$(cat "${RELIABILITY_JOBS_STUB_FILE}")"
else
  jobs_url="${api_url%/}/repos/${repo}/actions/runs/${run_id}/jobs?per_page=100"
  jobs_json="$(fetch_json "${jobs_url}")"
fi

required_gates=(
  soak-test
  chaos-test
  regression-gate
  canary-policy-check
)
required_envs=(
  staging
  preprod
)

for gate in "${required_gates[@]}"; do
  for target_env in "${required_envs[@]}"; do
    success_count="$(
      printf '%s' "${jobs_json}" \
        | jq --arg gate "${gate}" --arg target_env "${target_env}" \
          '[.jobs[]
            | select(.name | startswith($gate))
            | select((.name | ascii_downcase) | contains($target_env))
            | select(.conclusion == "success")
          ] | length'
    )"
    if [[ "${success_count}" -lt 1 ]]; then
      echo "missing successful reliability job for gate=${gate} env=${target_env}" >&2
      exit 1
    fi
  done
done

echo "reliability_release_gate=pass run_id=${run_id} age_seconds=${age_seconds}"
