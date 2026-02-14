#!/usr/bin/env bash
set -euo pipefail

work_root="${WORK_ROOT:-./artifacts/dr-drill}"
work_root="$(cd "$(dirname "$work_root")" && pwd)/$(basename "$work_root")"
fixture_root="${work_root}/fixture"
backup_root="${work_root}/backups"
restore_root="${work_root}/restore"

rm -rf "$work_root"
mkdir -p "$fixture_root/data/auth" "$fixture_root/data/abuse" "$fixture_root/runtime"

printf 'did-auth-state-seed\n' > "${fixture_root}/data/auth/oidc-auth-state.db"
printf 'abuse-state-seed\n' > "${fixture_root}/data/abuse/gateway-abuse-limit.db"
printf 'runtime-checkpoint\n' > "${fixture_root}/runtime/checkpoint.txt"

backup_output_file="${work_root}/backup-output.txt"
(
  cd "$fixture_root"
  SOURCE_PATHS="data runtime" BACKUP_ROOT="$backup_root" ../../../scripts/dr/backup_state.sh > "$backup_output_file"
)
backup_dir="$(grep '^backup_dir=' "$backup_output_file" | cut -d'=' -f2-)"

./scripts/dr/restore_state.sh "$backup_dir" "$restore_root" >"${work_root}/restore-output.txt"

expected_digest_file="${work_root}/expected.sha256"
restored_digest_file="${work_root}/restored.sha256"

find "$fixture_root" -type f | sort | while read -r path; do
  rel="${path#${fixture_root}/}"
  if command -v sha256sum >/dev/null 2>&1; then
    sum="$(sha256sum "$path" | awk '{print $1}')"
  else
    sum="$(shasum -a 256 "$path" | awk '{print $1}')"
  fi
  printf '%s  %s\n' "$sum" "$rel"
done > "$expected_digest_file"

find "$restore_root" -type f | sort | while read -r path; do
  rel="${path#${restore_root}/}"
  if command -v sha256sum >/dev/null 2>&1; then
    sum="$(sha256sum "$path" | awk '{print $1}')"
  else
    sum="$(shasum -a 256 "$path" | awk '{print $1}')"
  fi
  printf '%s  %s\n' "$sum" "$rel"
done > "$restored_digest_file"

diff -u "$expected_digest_file" "$restored_digest_file"

printf 'dr_restore_verification=pass\n'
printf 'artifact_root=%s\n' "$work_root"
