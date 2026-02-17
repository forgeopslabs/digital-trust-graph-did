#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# Backward-compatible wrapper for the M9 gate.
exec "${ROOT_DIR}/scripts/interop/run_m9_oidc4_conformance_gate.sh" "$@"
