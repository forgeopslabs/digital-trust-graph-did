#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "usage: $0 <backup_dir> [restore_root]" >&2
  exit 1
fi

backup_dir="$1"
restore_root="${2:-./artifacts/dr-restore}"
checksums_file="${backup_dir}/checksums.txt"

if [[ ! -d "$backup_dir" ]]; then
  echo "backup directory not found: $backup_dir" >&2
  exit 1
fi
if [[ ! -f "$checksums_file" ]]; then
  echo "missing checksums file: $checksums_file" >&2
  exit 1
fi

mkdir -p "$restore_root"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$backup_dir" && sha256sum -c checksums.txt)
else
  (cd "$backup_dir" && shasum -a 256 -c checksums.txt)
fi

while IFS= read -r line; do
  [[ -z "$line" ]] && continue
  archive_name="$(echo "$line" | awk '{print $2}')"
  archive_name="${archive_name#./}"
  tar -xzf "${backup_dir}/${archive_name}" -C "$restore_root"
done < "$checksums_file"

echo "restore_root=${restore_root}"
