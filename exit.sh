#!/bin/bash
# Пустой выход: VLESS, TCP, Reality, flow xtls-rprx-vision, ядро 26.11.9.
# Повторный запуск при уже записанном конфиге останавливается и ничего не меняет.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

require_root
if cascade_present "$XRAY_ETC"; then
  die "на этой машине уже есть конфиг. exit.sh только для пустого выхода и ничего не меняет."
fi

install_packages

if [[ -n "${CASCADE_ENTRY_IP:-}" ]]; then
  ENTRY_IP="$CASCADE_ENTRY_IP"
else
  prompt_value ENTRY_IP "IP входного сервера"
fi
valid_ipv4 "$ENTRY_IP" || die "нужен IPv4 входного сервера"

if [[ -n "${CASCADE_PORT:-}" ]]; then
  PORT="$CASCADE_PORT"
else
  prompt_value PORT "Порт" "443"
fi
valid_port "$PORT" || die "порт должен быть от 1 до 65535, порт 80 не используется"

if [[ -n "${CASCADE_EXIT_NAME:-}" ]]; then
  NAME="$CASCADE_EXIT_NAME"
else
  prompt_value NAME "Имя выхода" "exit"
fi
cascade_python validate-name --name "$NAME"

port_is_free "$PORT" || die "порт ${PORT} уже занят"

if [[ -n "${CASCADE_PUBLIC_IP:-}" ]]; then
  PUBLIC_IP="$CASCADE_PUBLIC_IP"
  valid_ipv4 "$PUBLIC_IP" || die "нужен внешний IPv4 этой машины"
else
  detected="$(detect_ipv4 || true)"
  ask_ipv4 PUBLIC_IP "Внешний IPv4 этой машины" "$detected"
fi

enable_bbr
install_xray_binary

umask 077
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
"$XRAY_BIN" x25519 > "$work/x25519.txt"
cascade_python write-exit \
  --x25519-file "$work/x25519.txt" \
  --port "$PORT" \
  --public-ip "$PUBLIC_IP" \
  --name "$NAME" \
  --config-out "$work/config.json" \
  --state-out "$work/cascade.json" \
  --link-out "$work/exit.link"

export XRAY_LOCATION_ASSET="$XRAY_ASSET"
export CASCADE_GEO_NO_RESTART=1
bash "$SCRIPT_DIR/geo-update.sh"
"$XRAY_BIN" run -test -c "$work/config.json"

install_systemd_unit
mkdir -p "$XRAY_ETC" /root
install -m 600 "$work/config.json" "$XRAY_ETC/config.json"
install -m 600 "$work/cascade.json" "$XRAY_ETC/cascade.json"
install -m 600 "$work/exit.link" /root/exit.link
secure_xray_files
install_geo_tool
install_geo_cron

if ufw_active; then
  ufw allow from "$ENTRY_IP" to any port "$PORT" proto tcp
  echo "Файрвол уже был включён. Порт ${PORT}/tcp открыт только для ${ENTRY_IP}."
else
  echo "UFW не активен. Скрипт его не включает. В панели хостера откройте порт ${PORT}/tcp только для ${ENTRY_IP}."
fi

systemctl enable xray
echo "Перезапуск Xray обрывает текущие сессии примерно на секунду. При первой установке сессий ещё нет."
systemctl restart xray
sleep 1
if ! systemctl is-active --quiet xray; then
  systemctl disable xray >/dev/null 2>&1 || true
  rm -f "$XRAY_ETC/config.json" "$XRAY_ETC/cascade.json" "$XRAY_ETC/.cascade-installed" /root/exit.link
  die "служба xray не запустилась. Записанный конфиг убран, машину можно настроить заново."
fi
touch "$XRAY_ETC/.cascade-installed"

echo ""
echo "Ссылка для входного сервера. В телефон её не добавляют и в переписку не копируют."
cat /root/exit.link
echo "Файл на этом сервере: /root/exit.link"
echo "xray=${XRAY_VERSION}"
echo "active=$(systemctl is-active xray)"
echo "port=${PORT}"
echo "geo_cron=every-6h-minute-17"
echo "RESULT=ok"
