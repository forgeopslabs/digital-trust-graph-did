#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
RUNNER="${ROOT_DIR}/scripts/ops/run_issue_test_matrix.sh"

bash "${RUNNER}" --issue "#141" --dry-run >/dev/null

if bash "${RUNNER}" --issue "#999" --dry-run >/dev/null 2>&1; then
  echo "expected unknown issue to fail" >&2
  exit 1
fi

echo "issue test matrix runner smoke tests passed"
