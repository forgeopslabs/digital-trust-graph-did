#!/usr/bin/env bash
set -euo pipefail

RELIABILITY_WORKFLOW="${1:-.github/workflows/reliability-gates.yml}"
RELEASE_WORKFLOW="${2:-.github/workflows/release-promotion.yml}"
WEEKLY_WORKFLOW="${3:-.github/workflows/reliability-weekly-report.yml}"
WEEKLY_REPORT_DIR="${4:-docs/runbooks/reliability-weekly}"

for file in "${RELIABILITY_WORKFLOW}" "${RELEASE_WORKFLOW}" "${WEEKLY_WORKFLOW}"; do
  if [[ ! -f "${file}" ]]; then
    echo "required workflow file is missing: ${file}" >&2
    exit 1
  fi
done

if [[ ! -d "${WEEKLY_REPORT_DIR}" ]]; then
  echo "weekly report directory not found: ${WEEKLY_REPORT_DIR}" >&2
  exit 1
fi

require_pattern() {
  local file="$1"
  local pattern="$2"
  local description="$3"
  if ! grep -Eq "${pattern}" "${file}"; then
    echo "missing expected governance control (${description}) in ${file}" >&2
    exit 1
  fi
}

require_pattern "${RELIABILITY_WORKFLOW}" 'schedule:' 'scheduled reliability execution'
require_pattern "${RELIABILITY_WORKFLOW}" 'target_env: \[staging, preprod\]' 'staging/preprod coverage'
require_pattern "${RELIABILITY_WORKFLOW}" 'open-remediation-item-on-failure:' 'automatic remediation issue creation'
require_pattern "${RELIABILITY_WORKFLOW}" 'retention-days: \$\{\{ env\.RELIABILITY_ARTIFACT_RETENTION_DAYS \}\}' 'artifact retention policy'

require_pattern "${RELEASE_WORKFLOW}" 'validate-reliability-gates:' 'release-blocking reliability gate'

require_pattern "${WEEKLY_WORKFLOW}" 'schedule:' 'weekly report schedule'
require_pattern "${WEEKLY_WORKFLOW}" 'generate_weekly_report\.sh' 'weekly report automation'
require_pattern "${WEEKLY_WORKFLOW}" 'retention-days:' 'weekly report retention'

weekly_report_count="$(
  find "${WEEKLY_REPORT_DIR}" -maxdepth 1 -type f -name '20??-W??.md' | wc -l | tr -d '[:space:]'
)"
if [[ "${weekly_report_count}" -lt 4 ]]; then
  echo "expected at least 4 weekly reliability reports, found ${weekly_report_count}" >&2
  exit 1
fi

echo "reliability_governance_policy=pass weekly_reports=${weekly_report_count}"
