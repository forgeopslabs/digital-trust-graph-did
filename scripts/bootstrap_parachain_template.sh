#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${1:-${ROOT_DIR}/chain/parachain-template}"
REPO_URL="${PARACHAIN_TEMPLATE_REPO:-https://github.com/paritytech/polkadot-sdk-parachain-template.git}"
PINNED_REF="${PARACHAIN_TEMPLATE_REF:-ab8a5f2c78653ffcc0b5b1a0e752a6ee49087b6a}"
RUNTIME_PACKAGE="${PARACHAIN_RUNTIME_PACKAGE:-parachain-template-runtime}"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "missing required command: $1" >&2
    exit 1
  fi
}

require_cmd git
require_cmd cargo

if [ ! -d "${TARGET_DIR}/.git" ]; then
  mkdir -p "$(dirname "${TARGET_DIR}")"
  git clone "${REPO_URL}" "${TARGET_DIR}"
fi

(
  cd "${TARGET_DIR}"
  git fetch origin "${PINNED_REF}" --depth 1
  git checkout --detach "${PINNED_REF}"
)

echo "Pinned parachain template to ${PINNED_REF}"

(
  cd "${TARGET_DIR}"
  cargo build --release -p "${RUNTIME_PACKAGE}"
)

wasm_path="${TARGET_DIR}/target/release/wbuild/parachain-template-runtime/parachain_template_runtime.wasm"
if [ ! -f "${wasm_path}" ]; then
  echo "runtime Wasm artifact not found at ${wasm_path}" >&2
  exit 1
fi

echo "Runtime Wasm artifact verified: ${wasm_path}"
echo "Bootstrap complete for ${TARGET_DIR}"
