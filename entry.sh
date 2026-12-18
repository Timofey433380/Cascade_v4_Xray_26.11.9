#!/bin/bash
# Пустой вход: клиенты по VLESS, XHTTP, Reality. До выхода — VLESS, TCP, Reality, vision.
# Повторный запуск на машине с конфигом останавливается и ничего не меняет.
# Клиентские ссылки здесь не создаются и в журнал не пишутся. Их показывает keys.sh.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

require_root
if cascade_present "$XRAY_ETC"; then
  die "каскад на этой машине уже стоит. entry.sh ничего не меняет. Новый выход подключают add-exit.sh, клиентов добавляет keys.sh."
fi

install_packages
umask 077
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if [[ -n "${CASCADE_EXIT_LINK:-}" ]]; then
  printf '%s\n' "$CASCADE_EXIT_LINK" > "$work/exit.link"
else
  echo "Вставьте одну строку ссылки с выходного сервера."
  prompt_value EXIT_LINK "Ссылка выходного сервера"
  printf '%s\n' "$EXIT_LINK" > "$work/exit.link"
fi
cascade_python inspect-exit-link --link-file "$work/exit.link" > "$work/inspect.txt"
mapfile -t inspected < "$work/inspect.txt"
EXIT_ADDRESS="${inspected[0]}"
EXIT_PORT="${inspected[1]}"
EXIT_FRAGMENT="${inspected[2]:-}"

if [[ -n "${CASCADE_PORT:-}" ]]; then
  PORT="$CASCADE_PORT"
else
  prompt_value PORT "Порт для клиентов" "443"
fi
valid_port "$PORT" || die "порт должен быть от 1 до 65535, порт 80 не используется"
port_is_free "$PORT" || die "порт ${PORT} уже занят"

if [[ -n "${CASCADE_EXIT_NAME:-}" ]]; then
  EXIT_NAME="$CASCADE_EXIT_NAME"
elif [[ -n "$EXIT_FRAGMENT" ]]; then
  prompt_value EXIT_NAME "Имя выхода" "$EXIT_FRAGMENT"
else
  prompt_value EXIT_NAME "Имя выхода"
fi
cascade_python validate-name --name "$EXIT_NAME"

echo "Проверяю TCP до выхода ${EXIT_ADDRESS}:${EXIT_PORT} до записи конфига."
cascade_python tcp-check --host "$EXIT_ADDRESS" --port "$EXIT_PORT"

if [[ -n "${CASCADE_PUBLIC_IP:-}" ]]; then
  PUBLIC_IP="$CASCADE_PUBLIC_IP"
  valid_ipv4 "$PUBLIC_IP" || die "нужен внешний IPv4 этой машины"
else
  detected="$(detect_ipv4 || true)"
  ask_ipv4 PUBLIC_IP "Внешний IPv4 этой машины" "$detected"
fi
if [[ "$PUBLIC_IP" == "$EXIT_ADDRESS" ]]; then
  die "IPv4 входа совпал с адресом выхода. В клиентскую ссылку должен попасть адрес входа."
fi

enable_bbr
install_xray_binary

"$XRAY_BIN" x25519 > "$work/x25519.txt"
cascade_python write-entry \
  --x25519-file "$work/x25519.txt" \
  --link-file "$work/exit.link" \
  --port "$PORT" \
  --public-ip "$PUBLIC_IP" \
  --exit-name "$EXIT_NAME" \
  --config-out "$work/config.json" \
  --state-out "$work/cascade.json"

export XRAY_LOCATION_ASSET="$XRAY_ASSET"
export CASCADE_GEO_NO_RESTART=1
bash "$SCRIPT_DIR/geo-update.sh"
"$XRAY_BIN" run -test -c "$work/config.json"

install_systemd_unit
mkdir -p "$XRAY_ETC"
install -m 600 "$work/config.json" "$XRAY_ETC/config.json"
install -m 600 "$work/cascade.json" "$XRAY_ETC/cascade.json"
secure_xray_files
publish_tree
install_geo_cron

if ufw_active; then
  ufw allow "${PORT}/tcp"
  echo "Файрвол уже был включён. Для клиентов открыт порт ${PORT}/tcp."
else
  echo "UFW не активен. Скрипт его не включает. В панели хостера откройте порт ${PORT}/tcp."
fi

systemctl enable xray
echo "Перезапуск Xray обрывает текущие сессии примерно на секунду. При первой установке сессий ещё нет."
systemctl restart xray
sleep 1
if ! systemctl is-active --quiet xray; then
  systemctl disable xray >/dev/null 2>&1 || true
  rm -f "$XRAY_ETC/config.json" "$XRAY_ETC/cascade.json" "$XRAY_ETC/.cascade-installed"
  die "служба xray не запустилась. Записанный конфиг убран, машину можно настроить заново."
fi
touch "$XRAY_ETC/.cascade-installed"
rm -f "$work/exit.link" "$work/x25519.txt"

echo ""
echo "Вход установлен. Клиентскую ссылку создаёт keys.sh add ИМЯ и показывает keys.sh show ИМЯ."
echo "Общий выход: ${EXIT_NAME} ${EXIT_ADDRESS}"
echo "IPv4 входа в будущих ссылках: ${PUBLIC_IP}"
echo "xray=${XRAY_VERSION}"
echo "active=$(systemctl is-active xray)"
echo "port=${PORT}"
echo "strategy=IPIfNonMatch"
echo "freedom=UseIPv4"
echo "geo_cron=every-6h-minute-17"
echo "RESULT=ok"
