#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo "Usage: scripts/governance/simulate_retention_cleanup.sh <data-root> <retention-days> [legal-hold-manifest]" >&2
  exit 2
fi

DATA_ROOT="$1"
RETENTION_DAYS="$2"
LEGAL_HOLD_MANIFEST="${3:-}"

if [[ ! -d "${DATA_ROOT}" ]]; then
  echo "data root not found: ${DATA_ROOT}" >&2
  exit 1
fi
if ! [[ "${RETENTION_DAYS}" =~ ^[0-9]+$ ]]; then
  echo "retention-days must be an integer" >&2
  exit 1
fi
if [[ -n "${LEGAL_HOLD_MANIFEST}" && ! -f "${LEGAL_HOLD_MANIFEST}" ]]; then
  echo "legal hold manifest not found: ${LEGAL_HOLD_MANIFEST}" >&2
  exit 1
fi

is_legal_hold() {
  local rel_path="$1"
  if [[ -z "${LEGAL_HOLD_MANIFEST}" ]]; then
    return 1
  fi
  grep -Fxq "${rel_path}" "${LEGAL_HOLD_MANIFEST}"
}

deleted=0
preserved=0

while IFS= read -r candidate; do
  rel="${candidate#${DATA_ROOT}/}"
  if is_legal_hold "${rel}"; then
    preserved=$((preserved + 1))
    continue
  fi
  rm -f "${candidate}"
  deleted=$((deleted + 1))
done < <(find "${DATA_ROOT}" -type f -mtime +"${RETENTION_DAYS}" | sort)

echo "retention cleanup simulation complete"
echo "deleted=${deleted}"
echo "preserved_legal_hold=${preserved}"
