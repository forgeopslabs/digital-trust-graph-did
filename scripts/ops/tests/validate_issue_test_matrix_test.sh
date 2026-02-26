#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
VALIDATOR="${ROOT_DIR}/scripts/ops/validate_issue_test_matrix.sh"
MATRIX_FILE="${ROOT_DIR}/docs/runbooks/issue-test-matrix.2026Q1.json"

bash "${VALIDATOR}" "${MATRIX_FILE}"

tmp_dir="$(mktemp -d)"
trap 'rm -rf "${tmp_dir}"' EXIT

jq '.issues[0].testIds = []' "${MATRIX_FILE}" > "${tmp_dir}/invalid-empty-tests.json"
if bash "${VALIDATOR}" "${tmp_dir}/invalid-empty-tests.json" >/dev/null 2>&1; then
  echo "expected validation to fail when issue testIds are empty" >&2
  exit 1
fi

jq '(.issues) |= map(select(.id != "#142"))' "${MATRIX_FILE}" > "${tmp_dir}/invalid-missing-issue.json"
if bash "${VALIDATOR}" "${tmp_dir}/invalid-missing-issue.json" >/dev/null 2>&1; then
  echo "expected validation to fail when issue coverage is incomplete" >&2
  exit 1
fi

echo "issue test matrix validation tests passed"
