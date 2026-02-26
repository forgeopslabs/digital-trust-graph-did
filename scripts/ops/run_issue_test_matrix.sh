#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MATRIX_FILE="${ISSUE_TEST_MATRIX_FILE:-${ROOT_DIR}/docs/runbooks/issue-test-matrix.2026Q1.json}"
ISSUE_FILTER=""
DRY_RUN="false"

usage() {
  cat <<USAGE
Usage:
  scripts/ops/run_issue_test_matrix.sh [--issue #<id>] [--dry-run]

Examples:
  scripts/ops/run_issue_test_matrix.sh
  scripts/ops/run_issue_test_matrix.sh --issue #141
  scripts/ops/run_issue_test_matrix.sh --dry-run
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --issue)
      ISSUE_FILTER="${2:-}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

bash "${ROOT_DIR}/scripts/ops/validate_issue_test_matrix.sh" "${MATRIX_FILE}"

if [[ -n "${ISSUE_FILTER}" ]]; then
  if ! jq -e --arg issue "${ISSUE_FILTER}" '.issues | any(.id == $issue)' "${MATRIX_FILE}" >/dev/null; then
    echo "issue not found in matrix: ${ISSUE_FILTER}" >&2
    exit 1
  fi
fi

if [[ -n "${ISSUE_FILTER}" ]]; then
  selected_issues="$(jq -r --arg issue "${ISSUE_FILTER}" '.issues[] | select(.id == $issue) | .id' "${MATRIX_FILE}")"
else
  selected_issues="$(jq -r '.issues[].id' "${MATRIX_FILE}")"
fi

selected_test_ids="$(
  jq -r --arg issue "${ISSUE_FILTER}" '
    if $issue == "" then
      [.issues[].testIds[]]
    else
      [.issues[] | select(.id == $issue) | .testIds[]]
    end
    | unique[]
  ' "${MATRIX_FILE}"
)"

if [[ -z "${selected_test_ids}" ]]; then
  echo "no tests selected" >&2
  exit 1
fi

echo "Selected issues:"
echo "${selected_issues}" | sed 's/^/- /'
echo

echo "Selected test ids:"
echo "${selected_test_ids}" | sed 's/^/- /'
echo

failures=0
while IFS= read -r test_id; do
  [[ -z "${test_id}" ]] && continue

  command="$(jq -r --arg tid "${test_id}" '.testCatalog[] | select(.id == $tid) | .command' "${MATRIX_FILE}")"
  if [[ -z "${command}" ]]; then
    echo "ERROR: missing command for test id ${test_id}" >&2
    failures=$((failures + 1))
    continue
  fi

  echo "==> [${test_id}] ${command}"
  if [[ "${DRY_RUN}" == "true" ]]; then
    continue
  fi

  if ! (cd "${ROOT_DIR}" && bash -lc "${command}"); then
    echo "ERROR: test id ${test_id} failed" >&2
    failures=$((failures + 1))
  fi
  echo
done <<< "${selected_test_ids}"

if (( failures > 0 )); then
  echo "issue test matrix run failed (${failures} test command(s) failed)" >&2
  exit 1
fi

echo "issue test matrix run passed"
