#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MATRIX_FILE="${1:-${ROOT_DIR}/docs/runbooks/issue-test-matrix.2026Q1.json}"

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi

if [[ ! -f "${MATRIX_FILE}" ]]; then
  echo "issue test matrix file not found: ${MATRIX_FILE}" >&2
  exit 1
fi

failures=0
record_failure() {
  local msg="$1"
  echo "ERROR: ${msg}" >&2
  failures=$((failures + 1))
}

if ! jq -e '.version and .generatedAt and (.testCatalog | type == "array") and (.issues | type == "array")' "${MATRIX_FILE}" >/dev/null; then
  record_failure "matrix must define version/generatedAt/testCatalog/issues"
fi

catalog_count="$(jq '.testCatalog | length' "${MATRIX_FILE}")"
if [[ "${catalog_count}" -le 0 ]]; then
  record_failure "testCatalog must not be empty"
fi

if ! jq -e '(.testCatalog | map(.id) | length) == (.testCatalog | map(.id) | unique | length)' "${MATRIX_FILE}" >/dev/null; then
  record_failure "testCatalog ids must be unique"
fi

if ! jq -e 'all(.testCatalog[]; (.id | type == "string" and length > 0) and (.command | type == "string" and length > 0))' "${MATRIX_FILE}" >/dev/null; then
  record_failure "every testCatalog item must include non-empty id and command"
fi

if ! jq -e 'all(.issues[]; (.id | type == "string" and test("^#[0-9]+$")) and (.title | type == "string" and length > 0) and (.track | type == "string" and length > 0) and (.dependencies | type == "array") and (.testIds | type == "array" and length > 0))' "${MATRIX_FILE}" >/dev/null; then
  record_failure "every issue entry must include id/title/track/dependencies/testIds"
fi

if ! jq -e '(.issues | map(.id) | length) == (.issues | map(.id) | unique | length)' "${MATRIX_FILE}" >/dev/null; then
  record_failure "issue ids must be unique"
fi

actual_ids="$(jq -r '.issues[].id' "${MATRIX_FILE}" | sort)"
expected_ids="$(for i in $(seq 106 142); do echo "#${i}"; done | sort)"
if [[ "${actual_ids}" != "${expected_ids}" ]]; then
  record_failure "issues must contain every id from #106 through #142 exactly once"
fi

if ! jq -e '
  . as $root
  | all(
      .issues[];
      .testIds
      | all(.[]; . as $tid | $root.testCatalog | any(.id == $tid))
    )
' "${MATRIX_FILE}" >/dev/null; then
  record_failure "every issue testIds entry must reference an existing testCatalog id"
fi

if ! jq -e '
  . as $root
  | all(
      .issues[];
      .dependencies
      | all(.[]; . as $dep | $root.issues | any(.id == $dep))
    )
' "${MATRIX_FILE}" >/dev/null; then
  record_failure "every dependency must reference an existing issue id"
fi

if ! jq -e 'all(.issues[]; (.id as $id | .dependencies | all(. != $id)))' "${MATRIX_FILE}" >/dev/null; then
  record_failure "issue dependency list must not include the issue itself"
fi

if (( failures > 0 )); then
  echo "issue test matrix validation failed (${failures} issue(s))" >&2
  exit 1
fi

echo "issue test matrix validation passed"
