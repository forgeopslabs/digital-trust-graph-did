#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/governance/simulate_retention_cleanup.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

DATA_ROOT="${TMP_DIR}/data"
mkdir -p "${DATA_ROOT}/security/incidents" "${DATA_ROOT}/logs"

OLD_DELETE="${DATA_ROOT}/logs/old-delete.log"
OLD_HOLD="${DATA_ROOT}/security/incidents/hold.log"
NEW_KEEP="${DATA_ROOT}/logs/new.log"

printf '%s\n' old > "${OLD_DELETE}"
printf '%s\n' hold > "${OLD_HOLD}"
printf '%s\n' new > "${NEW_KEEP}"

# Set old files to an old timestamp.
touch -t 202401010101 "${OLD_DELETE}" "${OLD_HOLD}"

HOLD_MANIFEST="${TMP_DIR}/legal-hold.txt"
printf '%s\n' "security/incidents/hold.log" > "${HOLD_MANIFEST}"

"${SCRIPT}" "${DATA_ROOT}" 30 "${HOLD_MANIFEST}"

if [[ -f "${OLD_DELETE}" ]]; then
  echo "expected old non-held file to be deleted" >&2
  exit 1
fi
if [[ ! -f "${OLD_HOLD}" ]]; then
  echo "expected legal-hold file to be preserved" >&2
  exit 1
fi
if [[ ! -f "${NEW_KEEP}" ]]; then
  echo "expected new file to remain" >&2
  exit 1
fi

echo "retention cleanup tests passed"
