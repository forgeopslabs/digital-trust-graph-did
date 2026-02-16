#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"

if rg -n "CHAIN_SIGNER_URI" \
  services \
  .github/workflows \
  scripts/interop \
  -g '!scripts/interop/assert_no_server_signer.sh'; then
  echo "server-signer configuration reference found; BYOI cutover guard failed" >&2
  exit 1
fi

echo "BYOI cutover guard passed: no server-signer configuration references in runtime paths."
