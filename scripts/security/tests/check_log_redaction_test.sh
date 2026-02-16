#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
CHECK_SCRIPT="${ROOT_DIR}/scripts/security/check_log_redaction.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

SAFE_FILE="${TMP_DIR}/safe.rs"
cat > "${SAFE_FILE}" <<'EOF'
fn log_safe() {
    tracing::info!(event = "safe", "no secrets here");
}
EOF

"${CHECK_SCRIPT}" "${SAFE_FILE}"

UNSAFE_FILE="${TMP_DIR}/unsafe.rs"
cat > "${UNSAFE_FILE}" <<'EOF'
fn log_unsafe(sig: &str) {
    tracing::warn!(signature_base64 = %sig, "unsafe logging");
}
EOF

if "${CHECK_SCRIPT}" "${UNSAFE_FILE}" >/dev/null 2>&1; then
  echo "expected unsafe redaction fixture to fail" >&2
  exit 1
fi

echo "log redaction tests passed"
