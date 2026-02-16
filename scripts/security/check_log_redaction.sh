#!/usr/bin/env bash
set -euo pipefail

if ! command -v rg >/dev/null 2>&1; then
  echo "rg is required" >&2
  exit 1
fi

targets=("$@")
if [[ ${#targets[@]} -eq 0 ]]; then
  targets=("services")
fi

pattern='(info!|warn!|error!|debug!|trace!|tracing::(info|warn|error|debug|trace)!)[^\n]*(signature_base64|signatureBase64|issuer_secret_key_multibase|issuerSecretKeyMultibase|OIDC_SIGNING_KEY_MULTIBASE|private[_-]?key|secret[_-]?key)'

matches_file="$(mktemp)"
trap 'rm -f "${matches_file}"' EXIT

rg --pcre2 -n -H "${pattern}" "${targets[@]}" -g '*.rs' > "${matches_file}" || true

if [[ -s "${matches_file}" ]]; then
  echo "log redaction check failed; sensitive fields appear in logging statements:" >&2
  cat "${matches_file}" >&2
  exit 1
fi

echo "log redaction check passed"
