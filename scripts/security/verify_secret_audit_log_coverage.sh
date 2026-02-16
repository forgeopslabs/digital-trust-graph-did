#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: scripts/security/verify_secret_audit_log_coverage.sh <audit-log-json>" >&2
  exit 2
fi

AUDIT_LOG="$1"
if [[ ! -f "${AUDIT_LOG}" ]]; then
  echo "audit log file not found: ${AUDIT_LOG}" >&2
  exit 1
fi

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi

failures=0

check() {
  local expr="$1"
  local message="$2"
  if ! jq -e "${expr}" "${AUDIT_LOG}" >/dev/null 2>&1; then
    echo "ERROR: ${message}" >&2
    failures=$((failures + 1))
  fi
}

check '.metadata.retentionDays >= 365' "retentionDays must be >= 365"
check '.events | type == "array" and length > 0' "events array must be non-empty"
check '
  .events
  | all(.[]; has("action") and has("secretId") and has("actor") and has("timestampUtc") and has("result"))
' "each event must include action, secretId, actor, timestampUtc, and result"
check '.events | any(.action == "secret.access")' "missing secret.access event"
check '.events | any(.action == "secret.update")' "missing secret.update event"
check '.events | any(.action == "secret.rotate")' "missing secret.rotate event"
check '.events | any(.action == "secret.revoke")' "missing secret.revoke event"

if (( failures > 0 )); then
  echo "secret audit-log coverage verification failed (${failures} issue(s))" >&2
  exit 1
fi

echo "secret audit-log coverage verified"
