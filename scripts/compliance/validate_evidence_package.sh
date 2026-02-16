#!/usr/bin/env bash
set -euo pipefail

EVIDENCE_INDEX_FILE="${1:-docs/compliance/evidence-index.latest.json}"
GAP_TRACKER_FILE="${2:-docs/compliance/control-gaps-tracker.2026Q1.json}"
REVIEW_FILE="${3:-docs/compliance/reviews/2026Q1-access-change-review.md}"

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi

for file in "${EVIDENCE_INDEX_FILE}" "${GAP_TRACKER_FILE}" "${REVIEW_FILE}"; do
  if [[ ! -f "${file}" ]]; then
    echo "required compliance artifact missing: ${file}" >&2
    exit 1
  fi
done

date_to_epoch() {
  local ts="$1"
  if date -u -d "${ts}" +%s >/dev/null 2>&1; then
    date -u -d "${ts}" +%s
    return
  fi
  date -u -j -f "%Y-%m-%dT%H:%M:%SZ" "${ts}" "+%s"
}

validate_json_shape() {
  local file="$1"
  jq -e '
    (.framework | type == "string" and length > 0) and
    (.version | type == "string" and length > 0) and
    (.generatedAt | type == "string" and length > 0) and
    (.auditWindow.start | type == "string" and length > 0) and
    (.auditWindow.end | type == "string" and length > 0) and
    (.overallStatus | type == "string" and length > 0) and
    (.controls | type == "array" and length > 0)
  ' "${file}" >/dev/null
}

if ! validate_json_shape "${EVIDENCE_INDEX_FILE}"; then
  echo "evidence index has invalid schema: ${EVIDENCE_INDEX_FILE}" >&2
  exit 1
fi

if ! jq -e '
  (.items | type == "array") and
  all(.items[]; (.id | type == "string" and length > 0) and
                 (.controlId | type == "string" and length > 0) and
                 (.owner | type == "string" and length > 0) and
                 (.dueDate | type == "string" and length > 0) and
                 (.status | type == "string" and length > 0))
' "${GAP_TRACKER_FILE}" >/dev/null; then
  echo "control gap tracker has invalid schema or missing accountability fields: ${GAP_TRACKER_FILE}" >&2
  exit 1
fi

review_approval_count="$(grep -c '^- Approved by:' "${REVIEW_FILE}" || true)"
if [[ "${review_approval_count}" -lt 2 ]]; then
  echo "quarterly review must include at least two approval records: ${REVIEW_FILE}" >&2
  exit 1
fi

review_completed_at="$(grep -E '^- Review Completed At:' "${REVIEW_FILE}" | sed -E 's/^- Review Completed At:[[:space:]]*//')"
if [[ -z "${review_completed_at}" ]]; then
  echo "review file is missing completed timestamp: ${REVIEW_FILE}" >&2
  exit 1
fi

audit_start_iso="$(jq -r '.auditWindow.start + "T00:00:00Z"' "${EVIDENCE_INDEX_FILE}")"
audit_end_iso="$(jq -r '.auditWindow.end + "T23:59:59Z"' "${EVIDENCE_INDEX_FILE}")"
review_epoch="$(date_to_epoch "${review_completed_at}")"
audit_start_epoch="$(date_to_epoch "${audit_start_iso}")"
audit_end_epoch="$(date_to_epoch "${audit_end_iso}")"
if [[ "${review_epoch}" -lt "${audit_start_epoch}" || "${review_epoch}" -gt "${audit_end_epoch}" ]]; then
  echo "review completion timestamp is outside audit window" >&2
  exit 1
fi

failing_controls="$(jq -r '.controls[] | select(.status != "pass") | .id' "${EVIDENCE_INDEX_FILE}")"
if [[ -n "${failing_controls}" ]]; then
  while IFS= read -r control_id; do
    if [[ -z "${control_id}" ]]; then
      continue
    fi
    match_count="$(jq --arg control_id "${control_id}" '[.items[] | select(.controlId == $control_id)] | length' "${GAP_TRACKER_FILE}")"
    if [[ "${match_count}" -lt 1 ]]; then
      echo "missing control gap tracker entry for failing control: ${control_id}" >&2
      exit 1
    fi
  done <<< "${failing_controls}"
fi

echo "compliance_evidence_validation=pass review_approvals=${review_approval_count}"
