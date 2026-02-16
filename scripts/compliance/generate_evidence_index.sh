#!/usr/bin/env bash
set -euo pipefail

MAP_FILE="${1:-docs/compliance/soc2-evidence-map.v1.json}"
OUTPUT_JSON="${2:-artifacts/compliance/evidence-index.json}"
OUTPUT_MD="${3:-artifacts/compliance/evidence-index.md}"

AUDIT_PERIOD_START="${AUDIT_PERIOD_START:-2026-01-01}"
AUDIT_PERIOD_END="${AUDIT_PERIOD_END:-2026-03-31}"
AUDIT_START_ISO="${AUDIT_PERIOD_START}T00:00:00Z"
AUDIT_END_ISO="${AUDIT_PERIOD_END}T23:59:59Z"

REPO="${GITHUB_REPOSITORY:-}"
TOKEN="${GITHUB_TOKEN:-${GH_TOKEN:-}}"
API_URL="${GITHUB_API_URL:-https://api.github.com}"
WORKFLOW_RUNS_STUB_FILE="${WORKFLOW_RUNS_STUB_FILE:-}"
WORKFLOW_EVIDENCE_FALLBACK_FILE="${WORKFLOW_EVIDENCE_FALLBACK_FILE:-docs/compliance/workflow-evidence.latest.json}"

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi

if [[ ! -f "${MAP_FILE}" ]]; then
  echo "evidence map file not found: ${MAP_FILE}" >&2
  exit 1
fi

date_to_epoch() {
  local ts="$1"
  if date -u -d "${ts}" +%s >/dev/null 2>&1; then
    date -u -d "${ts}" +%s
    return
  fi
  date -u -j -f "%Y-%m-%dT%H:%M:%SZ" "${ts}" "+%s"
}

within_window() {
  local ts="$1"
  local ts_epoch start_epoch end_epoch
  ts_epoch="$(date_to_epoch "${ts}")"
  start_epoch="$(date_to_epoch "${AUDIT_START_ISO}")"
  end_epoch="$(date_to_epoch "${AUDIT_END_ISO}")"
  [[ "${ts_epoch}" -ge "${start_epoch}" && "${ts_epoch}" -le "${end_epoch}" ]]
}

fetch_workflow_record_from_api() {
  local workflow_file="$1"
  if [[ -z "${TOKEN}" || -z "${REPO}" ]]; then
    return 1
  fi
  local runs_url
  runs_url="${API_URL%/}/repos/${REPO}/actions/workflows/${workflow_file}/runs?status=completed&per_page=30"
  local runs_json selected
  runs_json="$(
    curl -fsSL \
      -H "Accept: application/vnd.github+json" \
      -H "Authorization: Bearer ${TOKEN}" \
      "${runs_url}"
  )" || return 1
  selected="$(
    printf '%s' "${runs_json}" \
      | jq -c --arg start "${AUDIT_START_ISO}" --arg end "${AUDIT_END_ISO}" \
        '[.workflow_runs[] | select(.created_at >= $start and .created_at <= $end)] | .[0] // empty'
  )"
  if [[ -z "${selected}" ]]; then
    return 1
  fi
  jq -c '{
      workflowFile: .path,
      createdAt: .created_at,
      conclusion: .conclusion,
      url: .html_url
    }' <<<"${selected}"
}

fetch_workflow_record_from_file() {
  local workflow_file="$1"
  local source_file="$2"
  if [[ -z "${source_file}" || ! -f "${source_file}" ]]; then
    return 1
  fi
  jq -c --arg workflow_file "${workflow_file}" \
    '.workflows[] | select(.workflowFile == $workflow_file) | {
      workflowFile: .workflowFile,
      createdAt: .createdAt,
      conclusion: .conclusion,
      url: .url
    }' "${source_file}" | head -n 1
}

resolve_workflow_record() {
  local workflow_file="$1"
  if [[ -n "${WORKFLOW_RUNS_STUB_FILE}" ]]; then
    fetch_workflow_record_from_file "${workflow_file}" "${WORKFLOW_RUNS_STUB_FILE}" && return 0
  fi
  fetch_workflow_record_from_api "${workflow_file}" && return 0
  fetch_workflow_record_from_file "${workflow_file}" "${WORKFLOW_EVIDENCE_FALLBACK_FILE}" && return 0
  return 1
}

mkdir -p "$(dirname "${OUTPUT_JSON}")"

overall_status="pass"
controls_tmp="$(mktemp)"

while IFS= read -r control; do
  control_id="$(jq -r '.id' <<<"${control}")"
  objective="$(jq -r '.objective' <<<"${control}")"
  owner="$(jq -r '.owner' <<<"${control}")"

  control_status="pass"
  evidence_tmp="$(mktemp)"

  while IFS= read -r evidence; do
    evidence_id="$(jq -r '.id' <<<"${evidence}")"
    evidence_type="$(jq -r '.type' <<<"${evidence}")"
    description="$(jq -r '.description // ""' <<<"${evidence}")"

    case "${evidence_type}" in
      file)
        path="$(jq -r '.path' <<<"${evidence}")"
        captured_at="$(jq -r '.capturedAt // ""' <<<"${evidence}")"
        status="pass"
        reason=""
        if [[ ! -f "${path}" ]]; then
          status="fail"
          reason="file missing"
        elif [[ -n "${captured_at}" ]] && ! within_window "${captured_at}"; then
          status="fail"
          reason="capturedAt outside audit window"
        fi
        if [[ "${status}" != "pass" ]]; then
          control_status="fail"
          overall_status="fail"
        fi
        jq -n \
          --arg id "${evidence_id}" \
          --arg type "${evidence_type}" \
          --arg description "${description}" \
          --arg source "${path}" \
          --arg capturedAt "${captured_at}" \
          --arg status "${status}" \
          --arg reason "${reason}" \
          '{
            id: $id,
            type: $type,
            description: $description,
            source: $source,
            capturedAt: $capturedAt,
            status: $status,
            reason: $reason
          }' >> "${evidence_tmp}"
        ;;
      workflow_run)
        workflow_file="$(jq -r '.workflowFile' <<<"${evidence}")"
        status="pass"
        reason=""
        created_at=""
        conclusion=""
        source_url=""
        if workflow_record="$(resolve_workflow_record "${workflow_file}")"; then
          created_at="$(jq -r '.createdAt // ""' <<<"${workflow_record}")"
          conclusion="$(jq -r '.conclusion // ""' <<<"${workflow_record}")"
          source_url="$(jq -r '.url // ""' <<<"${workflow_record}")"
          if [[ "${conclusion}" != "success" ]]; then
            status="fail"
            reason="workflow run conclusion is not success"
          elif [[ -z "${created_at}" ]] || ! within_window "${created_at}"; then
            status="fail"
            reason="workflow run is outside audit window"
          fi
        else
          status="fail"
          reason="workflow evidence not found (API/stub/fallback)"
        fi
        if [[ "${status}" != "pass" ]]; then
          control_status="fail"
          overall_status="fail"
        fi
        jq -n \
          --arg id "${evidence_id}" \
          --arg type "${evidence_type}" \
          --arg description "${description}" \
          --arg source "${workflow_file}" \
          --arg capturedAt "${created_at}" \
          --arg status "${status}" \
          --arg reason "${reason}" \
          --arg conclusion "${conclusion}" \
          --arg sourceUrl "${source_url}" \
          '{
            id: $id,
            type: $type,
            description: $description,
            source: $source,
            sourceUrl: $sourceUrl,
            capturedAt: $capturedAt,
            conclusion: $conclusion,
            status: $status,
            reason: $reason
          }' >> "${evidence_tmp}"
        ;;
      *)
        control_status="fail"
        overall_status="fail"
        jq -n \
          --arg id "${evidence_id}" \
          --arg type "${evidence_type}" \
          --arg description "${description}" \
          '{
            id: $id,
            type: $type,
            description: $description,
            status: "fail",
            reason: "unsupported evidence type"
          }' >> "${evidence_tmp}"
        ;;
    esac
  done < <(jq -c '.requiredEvidence[]' <<<"${control}")

  evidence_json="$(jq -s '.' "${evidence_tmp}")"
  rm -f "${evidence_tmp}"

  jq -n \
    --arg id "${control_id}" \
    --arg objective "${objective}" \
    --arg owner "${owner}" \
    --arg status "${control_status}" \
    --argjson evidence "${evidence_json}" \
    '{
      id: $id,
      objective: $objective,
      owner: $owner,
      status: $status,
      evidence: $evidence
    }' >> "${controls_tmp}"
done < <(jq -c '.controls[]' "${MAP_FILE}")

controls_json="$(jq -s '.' "${controls_tmp}")"
rm -f "${controls_tmp}"

jq -n \
  --arg generatedAt "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg auditStart "${AUDIT_PERIOD_START}" \
  --arg auditEnd "${AUDIT_PERIOD_END}" \
  --arg overallStatus "${overall_status}" \
  --arg mapFile "${MAP_FILE}" \
  --arg framework "$(jq -r '.framework' "${MAP_FILE}")" \
  --arg version "$(jq -r '.version' "${MAP_FILE}")" \
  --argjson controls "${controls_json}" \
  '{
    framework: $framework,
    version: $version,
    generatedAt: $generatedAt,
    auditWindow: {
      start: $auditStart,
      end: $auditEnd
    },
    sourceMap: $mapFile,
    overallStatus: $overallStatus,
    controls: $controls
  }' > "${OUTPUT_JSON}"

{
  echo "# Compliance Evidence Index"
  echo
  echo "- Framework: $(jq -r '.framework' "${OUTPUT_JSON}")"
  echo "- Version: $(jq -r '.version' "${OUTPUT_JSON}")"
  echo "- Generated At: $(jq -r '.generatedAt' "${OUTPUT_JSON}")"
  echo "- Audit Window: $(jq -r '.auditWindow.start' "${OUTPUT_JSON}") to $(jq -r '.auditWindow.end' "${OUTPUT_JSON}")"
  echo "- Overall Status: $(jq -r '.overallStatus' "${OUTPUT_JSON}")"
  echo
  echo "## Control Status"
  echo
  echo "| Control | Owner | Status |"
  echo "| --- | --- | --- |"
  jq -r '.controls[] | "| \(.id) | \(.owner) | \(.status) |"' "${OUTPUT_JSON}"
  echo
  echo "## Missing/Failed Evidence"
  echo
  echo "| Control | Evidence | Reason |"
  echo "| --- | --- | --- |"
  jq -r '
    .controls[] as $c
    | $c.evidence[]
    | select(.status != "pass")
    | "| \($c.id) | \(.id) | \(.reason // "failed") |"
  ' "${OUTPUT_JSON}"
} > "${OUTPUT_MD}"

echo "compliance_evidence_json=${OUTPUT_JSON}"
echo "compliance_evidence_md=${OUTPUT_MD}"
