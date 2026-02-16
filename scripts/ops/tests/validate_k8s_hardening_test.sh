#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
VALIDATOR="${ROOT_DIR}/scripts/ops/validate_k8s_hardening.sh"
INSECURE_FIXTURE="${ROOT_DIR}/ops/k8s/policy-tests/insecure-workload.yaml"

if ! command -v kustomize >/dev/null 2>&1; then
  echo "kustomize is required for hardening validation tests" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

RENDERED_PROD="${TMP_DIR}/prod.yaml"
kustomize build "${ROOT_DIR}/ops/k8s/overlays/prod" > "${RENDERED_PROD}"

"${VALIDATOR}" "${RENDERED_PROD}"

if "${VALIDATOR}" "${INSECURE_FIXTURE}" >/dev/null 2>&1; then
  echo "expected insecure fixture to fail hardening validation" >&2
  exit 1
fi

echo "k8s hardening validation tests passed"
