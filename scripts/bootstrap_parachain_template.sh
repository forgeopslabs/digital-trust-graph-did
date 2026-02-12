#!/usr/bin/env bash
set -euo pipefail

TARGET_DIR="${1:-chain/parachain-template}"
REPO_URL="https://github.com/paritytech/polkadot-sdk-parachain-template.git"

if [ -d "${TARGET_DIR}/.git" ]; then
  echo "Template already exists at ${TARGET_DIR}"
  exit 0
fi

mkdir -p "$(dirname "${TARGET_DIR}")"
git clone --depth 1 "${REPO_URL}" "${TARGET_DIR}"

echo "Parachain template cloned to ${TARGET_DIR}"
