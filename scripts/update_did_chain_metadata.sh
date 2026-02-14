#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WS_URL="${1:-ws://127.0.0.1:9944}"
OUTPUT="${ROOT_DIR}/crates/did-chain-client/metadata/parachain.scale"

if ! command -v curl >/dev/null 2>&1; then
  echo "missing required command: curl" >&2
  exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "missing required command: jq" >&2
  exit 1
fi
if ! command -v xxd >/dev/null 2>&1; then
  echo "missing required command: xxd" >&2
  exit 1
fi

RPC_URL="${WS_URL/ws:\/\//http://}"

METADATA_HEX="$(curl -sS "${RPC_URL}" \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"state_getMetadata","params":[]}' \
  | jq -r '.result')"

if [[ -z "${METADATA_HEX}" || "${METADATA_HEX}" == "null" ]]; then
  echo "failed to fetch metadata from ${RPC_URL}" >&2
  exit 1
fi

printf '%s' "${METADATA_HEX#0x}" | xxd -r -p > "${OUTPUT}"

echo "wrote metadata to ${OUTPUT}"
