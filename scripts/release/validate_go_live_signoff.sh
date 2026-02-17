#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/release/validate_go_live_signoff.sh <signoff-json-path>

Validates that a go-live signoff checklist is fully green and release-blocking
requirements are met.
EOF
}

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  usage
  exit 0
fi

if [[ $# -ne 1 ]]; then
  usage >&2
  exit 2
fi

SIGNOFF_FILE="$1"
if [[ ! -f "${SIGNOFF_FILE}" ]]; then
  printf 'ERROR: signoff file not found: %s\n' "${SIGNOFF_FILE}" >&2
  exit 1
fi

if ! command -v jq >/dev/null 2>&1; then
  printf 'ERROR: jq is required\n' >&2
  exit 1
fi

if ! jq -e '.' "${SIGNOFF_FILE}" >/dev/null 2>&1; then
  printf 'ERROR: invalid JSON: %s\n' "${SIGNOFF_FILE}" >&2
  exit 1
fi

failures=0

require_jq() {
  local expr="$1"
  local message="$2"
  if ! jq -e "${expr}" "${SIGNOFF_FILE}" >/dev/null 2>&1; then
    printf 'ERROR: %s\n' "${message}" >&2
    failures=$((failures + 1))
  fi
}

require_jq '.schemaVersion == "1.0.0"' "schemaVersion must be 1.0.0"
require_jq '
  all(
    [.release.id, .release.imageTag, .release.commitSha, .release.preparedAtUtc, .release.preparedBy][];
    type == "string" and length > 0
  )
' "release metadata is incomplete"
require_jq '
  (.release.commitSha | test("^[0-9a-fA-F]{7,40}$")) and
  ((.release.commitSha | test("^0+$")) | not)
' "release.commitSha must be a non-placeholder git SHA"
require_jq '
  all(
    [.owners.releaseManager, .owners.security, .owners.sre, .owners.product][];
    .status == "approved" and
    (.name | type == "string" and length > 0) and
    (.signedAtUtc | type == "string" and length > 0)
  )
' "all required owners must be approved with signer and timestamp"
require_jq '
  (.rehearsal.executed == true) and
  (.rehearsal.executedAtUtc | type == "string" and length > 0) and
  (.rehearsal.workflowRunUrl | type == "string" and length > 0) and
  (.rehearsal.oidc4RollbackEvidence | type == "string" and length > 0) and
  all(
    [
      .rehearsal.stagingDeployment,
      .rehearsal.preprodDeployment,
      .rehearsal.rollbackSimulation,
      .rehearsal.oidc4RollbackDualStackDisable,
      .rehearsal.oidc4RollbackLegacyFallback
    ][];
    . == "green"
  )
' "rehearsal execution or deployment/rollback statuses are not fully green (including OIDC4 rollback criteria)"
require_jq '
  (.smokeChecks | type == "object" and length > 0 and all(.[]; . == "green"))
' "all smoke checks must be green"
require_jq '
  (.ciGates | type == "object" and length > 0 and all(.[]; . == "green"))
' "all CI gates must be green"
require_jq '
  (.blockingCriteria | type == "array" and length > 0 and all(.[]; type == "string" and length > 0))
' "blockingCriteria must be a non-empty list"
require_jq '
  all(
    [.escalation.primaryOnCall, .escalation.secondaryOnCall, .escalation.securityOnCall, .escalation.slackChannel, .escalation.incidentRunbook][];
    type == "string" and length > 0
  )
' "escalation contacts/runbook references are incomplete"
require_jq '
  (.evidence.folder | type == "string" and length > 0) and
  (.evidence.artifacts | type == "array" and length > 0 and all(.[]; type == "string" and length > 0))
' "evidence folder or artifacts are missing"

evidence_folder="$(jq -r '.evidence.folder // ""' "${SIGNOFF_FILE}")"
if [[ -z "${evidence_folder}" || ! -d "${evidence_folder}" ]]; then
  printf 'ERROR: evidence folder must exist on disk: %s\n' "${evidence_folder}" >&2
  failures=$((failures + 1))
fi

incident_runbook="$(jq -r '.escalation.incidentRunbook // ""' "${SIGNOFF_FILE}")"
if [[ -z "${incident_runbook}" || ! -f "${incident_runbook}" ]]; then
  printf 'ERROR: escalation incidentRunbook path must exist: %s\n' "${incident_runbook}" >&2
  failures=$((failures + 1))
fi

if ((failures > 0)); then
  printf 'go-live signoff validation failed (%d error(s))\n' "${failures}" >&2
  exit 1
fi

release_id="$(jq -r '.release.id' "${SIGNOFF_FILE}")"
printf 'go-live signoff validation passed for release %s\n' "${release_id}"
