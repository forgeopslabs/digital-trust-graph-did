#!/usr/bin/env bash
set -euo pipefail

matrix_file="${1:-docs/methods/reports/external-interop-matrix.latest.json}"

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi

if [[ ! -f "${matrix_file}" ]]; then
  echo "external interop matrix file not found: ${matrix_file}" >&2
  exit 1
fi

integration_count="$(jq '.integrations | length' "${matrix_file}")"
if [[ "${integration_count}" -lt 2 ]]; then
  echo "expected at least two external integrations, found ${integration_count}" >&2
  exit 1
fi

rp_count="$(jq '[.integrations[] | select(.type == "relying_party")] | length' "${matrix_file}")"
wallet_count="$(jq '[.integrations[] | select(.type == "wallet_tooling")] | length' "${matrix_file}")"
if [[ "${rp_count}" -lt 1 ]]; then
  echo "expected at least one relying_party integration in matrix" >&2
  exit 1
fi
if [[ "${wallet_count}" -lt 1 ]]; then
  echo "expected at least one wallet_tooling integration in matrix" >&2
  exit 1
fi

invalid_results="$(
  jq '[.integrations[] | select((.result != "pass") and (.result != "fail"))] | length' "${matrix_file}"
)"
if [[ "${invalid_results}" -ne 0 ]]; then
  echo "matrix contains invalid result values (expected pass/fail)" >&2
  exit 1
fi

blocking_without_owner="$(
  jq '[.integrations[]
      | select(.blocking == true)
      | select(
          (.remediation.owner // "" | length) == 0
          or (.remediation.targetVersion // "" | length) == 0
          or (.remediation.issue // "" | length) == 0
        )
    ] | length' "${matrix_file}"
)"
if [[ "${blocking_without_owner}" -ne 0 ]]; then
  echo "blocking interop gaps must include remediation.issue, remediation.owner, remediation.targetVersion" >&2
  exit 1
fi

blocking_fail_count="$(
  jq '[.integrations[] | select(.blocking == true and .result == "fail")] | length' "${matrix_file}"
)"

echo "external_interop_matrix=pass integrations=${integration_count} blocking_failures=${blocking_fail_count}"
