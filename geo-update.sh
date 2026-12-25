#!/bin/bash
# Проверка геофайлов. Xray перезапускается только если файл реально сменился.
set -euo pipefail

PATH=/usr/sbin:/usr/bin:/sbin:/bin
GEO_IP_URL="https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geoip.dat"
GEO_SITE_URL="https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geosite.dat"
ASSET="${XRAY_ASSET:-/usr/local/share/xray}"

exec 9>/var/lock/cascade-geo.lock
flock -n 9 || exit 0

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --max-time 120 -o "$tmp/geoip.dat" "$GEO_IP_URL"
curl -fsSL --max-time 120 -o "$tmp/geosite.dat" "$GEO_SITE_URL"

for name in geoip.dat geosite.dat; do
  size="$(stat -c%s "$tmp/$name")"
  if ((size <= 100000)); then
    echo "Остановка: $name слишком мал ($size байт), прежние файлы не трогаю." >&2
    exit 1
  fi
done

mkdir -p "$ASSET"
# Установщик ставит umask 077, и mkdir оставляет каталог закрытым.
# Служба работает от пользователя xray и должна читать geoip.dat и geosite.dat.
chmod 755 "$ASSET"
changed=0
for name in geoip.dat geosite.dat; do
  if [[ ! -f "$ASSET/$name" ]] || ! cmp -s "$tmp/$name" "$ASSET/$name"; then
    install -m 644 "$tmp/$name" "$ASSET/$name"
    changed=1
  fi
done
chmod 644 "$ASSET/geoip.dat" "$ASSET/geosite.dat"

if [[ "$changed" -eq 0 ]]; then
  exit 0
fi

if [[ "${CASCADE_GEO_NO_RESTART:-}" == "1" ]]; then
  exit 0
fi

echo "Геофайл сменился. Перезапуск Xray обрывает текущие сессии примерно на секунду." >&2
systemctl restart xray
