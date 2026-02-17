#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
VALIDATOR="${ROOT_DIR}/scripts/release/validate_go_live_signoff.sh"
TEMPLATE="${ROOT_DIR}/docs/releases/go-live-signoff.template.json"
INCIDENT_RUNBOOK="${ROOT_DIR}/docs/runbooks/security-incident-response.md"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

assert_pass() {
  local file="$1"
  if ! "${VALIDATOR}" "${file}" >/dev/null; then
    printf 'TEST FAILURE: expected pass for %s\n' "${file}" >&2
    exit 1
  fi
}

assert_fail() {
  local file="$1"
  if "${VALIDATOR}" "${file}" >/dev/null 2>&1; then
    printf 'TEST FAILURE: expected failure for %s\n' "${file}" >&2
    exit 1
  fi
}

EVIDENCE_DIR="${TMP_DIR}/docs/releases/evidence/2026-02-16-rc1"
mkdir -p "${EVIDENCE_DIR}"
touch "${EVIDENCE_DIR}/ci-run.txt"

VALID_FILE="${TMP_DIR}/go-live-signoff.valid.json"
jq \
  --arg evidenceFolder "${EVIDENCE_DIR}" \
  --arg incidentRunbook "${INCIDENT_RUNBOOK}" \
  '
  .release.id = "2026-02-16-rc1" |
  .release.imageTag = "v1.2.3" |
  .release.commitSha = "0123456789abcdef0123456789abcdef01234567" |
  .release.preparedAtUtc = "2026-02-16T01:00:00Z" |
  .release.preparedBy = "release-manager@example.com" |
  .owners.releaseManager = {name: "Release Manager", status: "approved", signedAtUtc: "2026-02-16T01:05:00Z"} |
  .owners.security = {name: "Security Lead", status: "approved", signedAtUtc: "2026-02-16T01:06:00Z"} |
  .owners.sre = {name: "SRE Lead", status: "approved", signedAtUtc: "2026-02-16T01:07:00Z"} |
  .owners.product = {name: "Product Lead", status: "approved", signedAtUtc: "2026-02-16T01:08:00Z"} |
  .rehearsal.executed = true |
  .rehearsal.executedAtUtc = "2026-02-16T01:09:00Z" |
  .rehearsal.workflowRunUrl = "https://github.com/keaz/digital-trust-graph-did/actions/runs/1" |
  .rehearsal.stagingDeployment = "green" |
  .rehearsal.preprodDeployment = "green" |
  .rehearsal.rollbackSimulation = "green" |
  .rehearsal.oidc4RollbackDualStackDisable = "green" |
  .rehearsal.oidc4RollbackLegacyFallback = "green" |
  .rehearsal.oidc4RollbackEvidence = "docs/releases/evidence/2026-02-16-rc1/oidc4-rollback-drill.log" |
  .smokeChecks |= with_entries(.value = "green") |
  .ciGates |= with_entries(.value = "green") |
  .escalation.primaryOnCall = "sre-primary@example.com" |
  .escalation.secondaryOnCall = "sre-secondary@example.com" |
  .escalation.securityOnCall = "security-oncall@example.com" |
  .escalation.slackChannel = "#release-war-room" |
  .escalation.incidentRunbook = $incidentRunbook |
  .evidence.folder = $evidenceFolder |
  .evidence.artifacts = [
    "https://github.com/keaz/digital-trust-graph-did/actions/runs/1",
    "healthz-readyz.log",
    "rollback-simulation.log"
  ]
  ' \
  "${TEMPLATE}" > "${VALID_FILE}"

assert_pass "${VALID_FILE}"

INVALID_OWNER_FILE="${TMP_DIR}/go-live-signoff.invalid-owner.json"
jq '.owners.security.status = "pending"' "${VALID_FILE}" > "${INVALID_OWNER_FILE}"
assert_fail "${INVALID_OWNER_FILE}"

INVALID_GATE_FILE="${TMP_DIR}/go-live-signoff.invalid-gate.json"
jq '.ciGates.rustQuality = "red"' "${VALID_FILE}" > "${INVALID_GATE_FILE}"
assert_fail "${INVALID_GATE_FILE}"

INVALID_EVIDENCE_FILE="${TMP_DIR}/go-live-signoff.invalid-evidence.json"
jq '.evidence.folder = "/tmp/not-present-evidence-folder"' "${VALID_FILE}" > "${INVALID_EVIDENCE_FILE}"
assert_fail "${INVALID_EVIDENCE_FILE}"

INVALID_OIDC4_ROLLBACK_FILE="${TMP_DIR}/go-live-signoff.invalid-oidc4-rollback.json"
jq '.rehearsal.oidc4RollbackEvidence = ""' "${VALID_FILE}" > "${INVALID_OIDC4_ROLLBACK_FILE}"
assert_fail "${INVALID_OIDC4_ROLLBACK_FILE}"

printf 'validate_go_live_signoff tests passed\n'
