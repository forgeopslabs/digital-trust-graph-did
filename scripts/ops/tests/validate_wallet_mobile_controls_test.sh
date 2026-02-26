#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
VALIDATOR="${ROOT_DIR}/scripts/ops/validate_wallet_mobile_controls.sh"

bash "${VALIDATOR}" "${ROOT_DIR}"

tmp_dir="$(mktemp -d)"
trap 'rm -rf "${tmp_dir}"' EXIT

mkdir -p "${tmp_dir}/apps"
cp -R "${ROOT_DIR}/apps/dtg-wallet-ios" "${tmp_dir}/apps/"

app_file="${tmp_dir}/apps/dtg-wallet-ios/DTGWalletApp.swift"
grep -v '\.onOpenURL' "${app_file}" > "${app_file}.tmp"
mv "${app_file}.tmp" "${app_file}"

if bash "${VALIDATOR}" "${tmp_dir}" >/dev/null 2>&1; then
  echo "expected validator to fail when deep-link handling is removed" >&2
  exit 1
fi

echo "wallet mobile controls validation tests passed"
