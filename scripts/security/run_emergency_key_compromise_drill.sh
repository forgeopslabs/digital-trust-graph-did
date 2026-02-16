#!/usr/bin/env bash
set -euo pipefail

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi

INCIDENT_ID="${INCIDENT_ID:-}"
COMPROMISED_KID="${COMPROMISED_KID:-}"
REPLACEMENT_KID="${REPLACEMENT_KID:-}"

if [[ -z "${INCIDENT_ID}" || -z "${COMPROMISED_KID}" || -z "${REPLACEMENT_KID}" ]]; then
  echo "INCIDENT_ID, COMPROMISED_KID, and REPLACEMENT_KID are required" >&2
  exit 1
fi

ESCALATION_CHANNEL="${ESCALATION_CHANNEL:-#security-oncall}"
OUTPUT_DIR="${OUTPUT_DIR:-artifacts/security/emergency-drills/${INCIDENT_ID}}"
mkdir -p "${OUTPUT_DIR}"

OUTPUT_FILE="${OUTPUT_DIR}/emergency-key-compromise-drill.json"

jq -n \
  --arg incidentId "${INCIDENT_ID}" \
  --arg compromisedKid "${COMPROMISED_KID}" \
  --arg replacementKid "${REPLACEMENT_KID}" \
  --arg channel "${ESCALATION_CHANNEL}" \
  --arg executedAt "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  '{
    incidentId: $incidentId,
    executedAtUtc: $executedAt,
    escalationChannel: $channel,
    compromisedKid: $compromisedKid,
    replacementKid: $replacementKid,
    steps: [
      {name: "revoke_compromised_key", status: "simulated_success"},
      {name: "promote_replacement_key", status: "simulated_success"},
      {name: "validate_jwks_rollover", status: "simulated_success"},
      {name: "confirm_token_issue_with_replacement", status: "simulated_success"},
      {name: "document_incident_timeline", status: "simulated_success"}
    ],
    rollbackPlan: {
      fallbackKid: $replacementKid,
      requiresSecurityApproval: true
    }
  }' > "${OUTPUT_FILE}"

echo "emergency drill evidence generated: ${OUTPUT_FILE}"
