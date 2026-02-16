#!/usr/bin/env bash
set -euo pipefail

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi

ROTATION_ID="${ROTATION_ID:-credential-rotation-$(date -u +%Y%m%dT%H%M%SZ)}"
OWNER="${OWNER:-platform-security@example.com}"
OUTPUT_DIR="${OUTPUT_DIR:-artifacts/security/rotation/${ROTATION_ID}}"
mkdir -p "${OUTPUT_DIR}"

OUTPUT_FILE="${OUTPUT_DIR}/service-credential-rotation-plan.json"

jq -n \
  --arg rotationId "${ROTATION_ID}" \
  --arg preparedAt "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg owner "${OWNER}" \
  '{
    rotationId: $rotationId,
    preparedAtUtc: $preparedAt,
    owner: $owner,
    workloads: [
      {
        class: "service_credentials",
        targetIntervalDays: 60,
        scope: ["redis", "database", "secret-store access"],
        automation: "managed-secret-store scheduled rotation job"
      },
      {
        class: "deployment_tokens",
        targetIntervalDays: 30,
        scope: ["container registry tokens", "deploy robot tokens", "ci deploy credentials"],
        automation: "ci scheduled rotation workflow"
      }
    ],
    controls: {
      shortLivedCredentialsRequired: true,
      manualApprovalRequired: true
    }
  }' > "${OUTPUT_FILE}"

echo "service credential rotation plan generated: ${OUTPUT_FILE}"
