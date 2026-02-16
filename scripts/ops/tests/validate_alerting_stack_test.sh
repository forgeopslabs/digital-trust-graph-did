#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
VALIDATOR="${ROOT_DIR}/scripts/ops/validate_alerting_stack.sh"
RULES_FILE="${ROOT_DIR}/ops/alerting/digital-trust-graph-alert-rules.yaml"
ROUTING_FILE="${ROOT_DIR}/ops/alerting/alertmanager-routing.yaml"
INVALID_RULES="${ROOT_DIR}/ops/alerting/testdata/invalid-alert-rules.yaml"

"${VALIDATOR}" "${RULES_FILE}" "${ROUTING_FILE}"

if "${VALIDATOR}" "${INVALID_RULES}" "${ROUTING_FILE}" >/dev/null 2>&1; then
  echo "expected invalid alert rules fixture to fail validation" >&2
  exit 1
fi

echo "alerting stack validation tests passed"
