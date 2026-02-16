#!/usr/bin/env bash
set -euo pipefail

if ! command -v rg >/dev/null 2>&1; then
  echo "rg is required" >&2
  exit 1
fi

scan_paths=("$@")
if [[ ${#scan_paths[@]} -eq 0 ]]; then
  scan_paths=(".")
fi

exclude_globs=(
  '!target/**'
  '!.git/**'
  '!.local/**'
  '!keys/**'
  '!artifacts/**'
  '!scripts/security/tests/**'
  '!docs/runbooks/load-test-artifacts/**'
  '!docs/runbooks/*.log'
)

matches_file="$(mktemp)"
trap 'rm -f "${matches_file}"' EXIT

rg --pcre2 -n -H \
  -g "${exclude_globs[0]}" \
  -g "${exclude_globs[1]}" \
  -g "${exclude_globs[2]}" \
  -g "${exclude_globs[3]}" \
  -g "${exclude_globs[4]}" \
  -g "${exclude_globs[5]}" \
  -g "${exclude_globs[6]}" \
  -g "${exclude_globs[7]}" \
  -e '-----BEGIN [A-Z ]*PRIVATE KEY-----' \
  -e 'ghp_[A-Za-z0-9]{30,}' \
  -e 'AKIA[0-9A-Z]{16}' \
  -e 'xox[baprs]-[A-Za-z0-9-]{10,}' \
  -e '(?i)(api[_-]?key|secret[_-]?access[_-]?key|private[_-]?key)\s*[:=]\s*["'\'']?[A-Za-z0-9+/=_-]{24,}' \
  "${scan_paths[@]}" > "${matches_file}" || true

if [[ -s "${matches_file}" ]]; then
  echo "plaintext secret scan failed; potential secret material detected:" >&2
  cat "${matches_file}" >&2
  exit 1
fi

echo "plaintext secret scan passed"
