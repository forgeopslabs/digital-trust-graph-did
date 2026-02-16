#!/usr/bin/env bash
set -euo pipefail

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi

NEXT_KID="${NEXT_KID:-}"
if [[ -z "${NEXT_KID}" ]]; then
  echo "NEXT_KID is required" >&2
  exit 1
fi

ACTIVATION_UTC="${ACTIVATION_UTC:-}"
if [[ -z "${ACTIVATION_UTC}" ]]; then
  echo "ACTIVATION_UTC is required (RFC3339 timestamp)" >&2
  exit 1
fi

PRIMARY_DEACTIVATION_UTC="${PRIMARY_DEACTIVATION_UTC:-}"
if [[ -z "${PRIMARY_DEACTIVATION_UTC}" ]]; then
  echo "PRIMARY_DEACTIVATION_UTC is required (RFC3339 timestamp)" >&2
  exit 1
fi

ROTATION_ID="${ROTATION_ID:-oidc-rotation-$(date -u +%Y%m%dT%H%M%SZ)}"
CURRENT_KID="${CURRENT_KID:-dtg-signing-key-1}"
ROLLBACK_KID="${ROLLBACK_KID:-${CURRENT_KID}}"
NEXT_KEY_SECRET_REF="${NEXT_KEY_SECRET_REF:-/digital-trust-graph/oidc/next-signing-key-multibase}"
OUTPUT_DIR="${OUTPUT_DIR:-artifacts/security/rotation/${ROTATION_ID}}"

mkdir -p "${OUTPUT_DIR}"

PLAN_FILE="${OUTPUT_DIR}/oidc-signing-key-rotation-plan.json"
ENV_FILE="${OUTPUT_DIR}/oidc-signing-key-rotation.env"

jq -n \
  --arg rotationId "${ROTATION_ID}" \
  --arg preparedAt "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg currentKid "${CURRENT_KID}" \
  --arg nextKid "${NEXT_KID}" \
  --arg activation "${ACTIVATION_UTC}" \
  --arg deactivation "${PRIMARY_DEACTIVATION_UTC}" \
  --arg rollbackKid "${ROLLBACK_KID}" \
  --arg nextKeySecretRef "${NEXT_KEY_SECRET_REF}" \
  '{
    rotationId: $rotationId,
    preparedAtUtc: $preparedAt,
    currentKid: $currentKid,
    nextKid: $nextKid,
    nextKeySecretRef: $nextKeySecretRef,
    activationUtc: $activation,
    primaryDeactivationUtc: $deactivation,
    rollbackKid: $rollbackKid,
    controls: {
      overlapWindowRequired: true,
      rollbackPrepared: true,
      plaintextSecretMaterialInPlan: false
    }
  }' > "${PLAN_FILE}"

cat > "${ENV_FILE}" <<EOF
OIDC_SIGNING_KID=${CURRENT_KID}
OIDC_NEXT_SIGNING_KID=${NEXT_KID}
OIDC_NEXT_SIGNING_ACTIVE_FROM=${ACTIVATION_UTC}
OIDC_PRIMARY_SIGNING_ACTIVE_UNTIL=${PRIMARY_DEACTIVATION_UTC}
OIDC_ROTATION_ROLLBACK_KID=${ROLLBACK_KID}
EOF

echo "rotation plan generated: ${PLAN_FILE}"
echo "rotation env generated: ${ENV_FILE}"
