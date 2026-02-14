#!/usr/bin/env bash
set -euo pipefail

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
    return
  fi
  shasum -a 256 "$1" | awk '{print $1}'
}

timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
backup_root="${BACKUP_ROOT:-./artifacts/dr-backups}"
backup_dir="${BACKUP_DIR:-${backup_root}/${timestamp}}"
source_paths="${SOURCE_PATHS:-data chain/config}"

mkdir -p "$backup_dir"
checksums_file="${backup_dir}/checksums.txt"
manifest_file="${backup_dir}/manifest.txt"
: > "$checksums_file"
: > "$manifest_file"

printf 'backup_timestamp=%s\n' "$timestamp" >> "$manifest_file"
printf 'source_paths=%s\n' "$source_paths" >> "$manifest_file"

for path in $source_paths; do
  if [[ ! -e "$path" ]]; then
    printf 'skip_missing=%s\n' "$path" >> "$manifest_file"
    continue
  fi

  archive_name="$(echo "$path" | tr '/' '_').tar.gz"
  archive_path="${backup_dir}/${archive_name}"
  tar -czf "$archive_path" "$path"
  checksum="$(hash_file "$archive_path")"
  printf '%s  %s\n' "$checksum" "$archive_name" >> "$checksums_file"
  printf 'archived=%s\n' "$path" >> "$manifest_file"
done

printf 'backup_dir=%s\n' "$backup_dir"
