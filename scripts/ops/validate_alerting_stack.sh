#!/usr/bin/env bash
set -euo pipefail

RULES_FILE="${1:-ops/alerting/digital-trust-graph-alert-rules.yaml}"
ROUTING_FILE="${2:-ops/alerting/alertmanager-routing.yaml}"

if [[ ! -f "${RULES_FILE}" ]]; then
  echo "alert rules file not found: ${RULES_FILE}" >&2
  exit 1
fi
if [[ ! -f "${ROUTING_FILE}" ]]; then
  echo "alert routing file not found: ${ROUTING_FILE}" >&2
  exit 1
fi

failures=0

record_failure() {
  local msg="$1"
  echo "ERROR: ${msg}" >&2
  failures=$((failures + 1))
}

alert_count="$(grep -c '^[[:space:]]*-[[:space:]]*alert:' "${RULES_FILE}" || true)"
if (( alert_count == 0 )); then
  record_failure "no alerts defined in ${RULES_FILE}"
fi

severity_count="$(grep -c '^[[:space:]]*severity:[[:space:]]*' "${RULES_FILE}" || true)"
if (( severity_count < alert_count )); then
  record_failure "every alert must set labels.severity"
fi

runbook_count="$(grep -c '^[[:space:]]*runbook:[[:space:]]*' "${RULES_FILE}" || true)"
if (( runbook_count < alert_count )); then
  record_failure "every alert must set annotations.runbook"
fi

if awk '
  /^[[:space:]]*severity:[[:space:]]*/ {
    gsub(/"/, "", $2);
    if ($2 != "page" && $2 != "warn") {
      bad = 1
    }
  }
  END { exit bad ? 0 : 1 }
' "${RULES_FILE}"; then
  record_failure "alert severity must be page or warn"
fi

if ! grep -q 'name: pagerduty-critical' "${ROUTING_FILE}"; then
  record_failure "routing file must define pagerduty-critical receiver"
fi
if ! grep -q 'name: slack-critical' "${ROUTING_FILE}"; then
  record_failure "routing file must define slack-critical receiver"
fi
if ! grep -q 'name: slack-warn' "${ROUTING_FILE}"; then
  record_failure "routing file must define slack-warn receiver"
fi

if ! grep -q 'severity="page"' "${ROUTING_FILE}"; then
  record_failure "routing file must map severity=page route"
fi
if ! grep -q 'severity="warn"' "${ROUTING_FILE}"; then
  record_failure "routing file must map severity=warn route"
fi

if ! grep -q '#dtg-oncall-critical' "${ROUTING_FILE}"; then
  record_failure "critical on-call channel mapping missing"
fi
if ! grep -q '#dtg-oncall-warn' "${ROUTING_FILE}"; then
  record_failure "warn on-call channel mapping missing"
fi

if (( failures > 0 )); then
  echo "alerting stack validation failed (${failures} issue(s))" >&2
  exit 1
fi

echo "alerting stack validation passed"
