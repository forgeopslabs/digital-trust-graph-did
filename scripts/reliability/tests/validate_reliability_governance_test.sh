#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/reliability/validate_reliability_governance.sh"

"${SCRIPT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

INVALID_RELIABILITY="${TMP_DIR}/reliability-gates.yml"
cat > "${INVALID_RELIABILITY}" <<'EOF'
name: Reliability Gates
on:
  workflow_dispatch:
jobs:
  soak-test:
    runs-on: ubuntu-latest
EOF

INVALID_RELEASE="${TMP_DIR}/release-promotion.yml"
cat > "${INVALID_RELEASE}" <<'EOF'
name: Release Promotion
on:
  workflow_dispatch:
jobs:
  deploy:
    runs-on: ubuntu-latest
EOF

INVALID_WEEKLY="${TMP_DIR}/reliability-weekly-report.yml"
cat > "${INVALID_WEEKLY}" <<'EOF'
name: Reliability Weekly Report
on:
  workflow_dispatch:
jobs:
  generate:
    runs-on: ubuntu-latest
EOF

INVALID_REPORT_DIR="${TMP_DIR}/weekly"
mkdir -p "${INVALID_REPORT_DIR}"
for week in 01 02 03; do
  cat > "${INVALID_REPORT_DIR}/2026-W${week}.md" <<EOF
# Weekly Reliability Report (2026-W${week})
EOF
done

if "${SCRIPT}" \
  "${INVALID_RELIABILITY}" \
  "${INVALID_RELEASE}" \
  "${INVALID_WEEKLY}" \
  "${INVALID_REPORT_DIR}" >/dev/null 2>&1; then
  echo "expected governance validation to fail with invalid workflow/report fixtures" >&2
  exit 1
fi

echo "validate_reliability_governance tests passed"
