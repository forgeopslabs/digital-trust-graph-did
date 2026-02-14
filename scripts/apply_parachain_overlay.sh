#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${1:-${ROOT_DIR}/chain/parachain-template}"
OVERLAY_DIR="${2:-${ROOT_DIR}/chain/overlays/parachain-template}"

if [ ! -d "${TARGET_DIR}" ]; then
  echo "target directory does not exist: ${TARGET_DIR}" >&2
  exit 1
fi

if [ ! -d "${OVERLAY_DIR}" ]; then
  echo "overlay directory does not exist: ${OVERLAY_DIR}" >&2
  exit 1
fi

while IFS= read -r -d '' src; do
  rel="${src#${OVERLAY_DIR}/}"
  dst="${TARGET_DIR}/${rel}"
  mkdir -p "$(dirname "${dst}")"
  cp "${src}" "${dst}"
done < <(find "${OVERLAY_DIR}" -type f -print0)

echo "Applied overlay from ${OVERLAY_DIR} to ${TARGET_DIR}"
