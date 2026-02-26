#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"

SIGNING_FILE="${ROOT_DIR}/apps/dtg-wallet-ios/Security/WalletSigningKeyManager.swift"
KEYCHAIN_FILE="${ROOT_DIR}/apps/dtg-wallet-ios/Security/KeychainStore.swift"
MODELS_FILE="${ROOT_DIR}/apps/dtg-wallet-ios/Models/WalletModels.swift"
APP_FILE="${ROOT_DIR}/apps/dtg-wallet-ios/DTGWalletApp.swift"
VIEWMODEL_FILE="${ROOT_DIR}/apps/dtg-wallet-ios/ViewModels/WalletViewModel.swift"
PARSER_FILE="${ROOT_DIR}/apps/dtg-wallet-ios/Support/WalletIncomingRequestParser.swift"

failures=0
record_failure() {
  local msg="$1"
  echo "ERROR: ${msg}" >&2
  failures=$((failures + 1))
}

for file in "${SIGNING_FILE}" "${KEYCHAIN_FILE}" "${MODELS_FILE}" "${APP_FILE}" "${VIEWMODEL_FILE}" "${PARSER_FILE}"; do
  if [[ ! -f "${file}" ]]; then
    record_failure "required wallet file is missing: ${file}"
  fi
done

if [[ -f "${SIGNING_FILE}" ]]; then
  rg -q 'SecureEnclave\.P256\.Signing\.PrivateKey' "${SIGNING_FILE}" || record_failure "wallet signer must use Secure Enclave key type"
  rg -q 'kSecAttrAccessibleWhenUnlockedThisDeviceOnly' "${SIGNING_FILE}" || record_failure "wallet signer must require device-only key accessibility"
  rg -q '\.privateKeyUsage' "${SIGNING_FILE}" || record_failure "wallet signer must require privateKeyUsage access control"
fi

if [[ -f "${KEYCHAIN_FILE}" ]]; then
  rg -q 'kSecAttrAccessibleWhenUnlockedThisDeviceOnly' "${KEYCHAIN_FILE}" || record_failure "keychain upsert must enforce this-device-only accessibility"
fi

if [[ -f "${MODELS_FILE}" ]]; then
  rg -q 'case active' "${MODELS_FILE}" || record_failure "credential status must include active"
  rg -q 'case expiringSoon' "${MODELS_FILE}" || record_failure "credential status must include expiringSoon"
  rg -q 'case suspended' "${MODELS_FILE}" || record_failure "credential status must include suspended"
  rg -q 'case expired' "${MODELS_FILE}" || record_failure "credential status must include expired"
  rg -q 'case revoked' "${MODELS_FILE}" || record_failure "credential status must include revoked"
fi

if [[ -f "${APP_FILE}" ]]; then
  rg -q '\.onOpenURL' "${APP_FILE}" || record_failure "wallet app must wire deep-link handling via onOpenURL"
  rg -q 'handleIncomingURL' "${APP_FILE}" || record_failure "wallet app must route incoming URLs to view model"
fi

if [[ -f "${VIEWMODEL_FILE}" ]]; then
  rg -q 'func handleIncomingURL\(_ url: URL\)' "${VIEWMODEL_FILE}" || record_failure "wallet view model must define incoming URL handler"
  rg -q 'WalletIncomingRequestParser\.parse' "${VIEWMODEL_FILE}" || record_failure "wallet view model must delegate incoming URL parsing to parser"
  rg -q 'approvePresentationRequest|denyPresentationRequest' "${VIEWMODEL_FILE}" || record_failure "wallet view model must provide explicit OIDC4VP approve/deny actions"
  rg -q 'createDid|rotateDidKey' "${VIEWMODEL_FILE}" || record_failure "wallet view model must expose DID lifecycle actions"
fi

if [[ -f "${PARSER_FILE}" ]]; then
  rg -q 'request_uri|requestUri|request' "${PARSER_FILE}" || record_failure "wallet parser must parse OIDC4VP request_uri parameters"
  rg -q 'credential_offer_uri|credentialOfferUri' "${PARSER_FILE}" || record_failure "wallet parser must parse OIDC4VCI credential_offer_uri parameters"
  rg -q 'credential_offer|credentialOffer' "${PARSER_FILE}" || record_failure "wallet parser must parse OIDC4VCI inline credential_offer parameters"
fi

if (( failures > 0 )); then
  echo "wallet mobile controls validation failed (${failures} issue(s))" >&2
  exit 1
fi

echo "wallet mobile controls validation passed"
