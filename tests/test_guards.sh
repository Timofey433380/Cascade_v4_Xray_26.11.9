#!/bin/bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=../lib/common.sh
source "$ROOT/lib/common.sh"

sample=$'Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 linux/amd64)\nA unified platform for anti-censorship.'
xray_version_matches "$sample" "26.11.9"
if xray_version_matches "$sample" "26.6.27"; then
  echo "версия 26.6.27 принята ошибочно" >&2
  exit 1
fi
if xray_version_matches $'Xray 26.11.90 (test)\n' "26.11.9"; then
  echo "версия 26.11.90 совпала с 26.11.9" >&2
  exit 1
fi

dir=$(mktemp -d)
if cascade_present "$dir"; then
  echo "пустой каталог принят за установленный каскад" >&2
  exit 1
fi
touch "$dir/config.json"
if ! cascade_present "$dir"; then
  echo "config.json не останавливает повторный запуск" >&2
  exit 1
fi
rm -rf "$dir"

valid_ipv4 "203.0.113.10"
if valid_ipv4 "203.0.113.010"; then
  echo "ведущий ноль в IPv4 принят" >&2
  exit 1
fi
if valid_port 80; then
  echo "порт 80 принят" >&2
  exit 1
fi
valid_port 443

for script in entry.sh exit.sh add-exit.sh keys.sh geo-update.sh; do
  bash -n "$ROOT/$script"
done
bash -n "$ROOT/lib/common.sh"
echo "guards ok"
