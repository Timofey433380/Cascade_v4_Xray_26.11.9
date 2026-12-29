#!/bin/bash
# Одна утилита клиентских ключей на входе.
# list и show не перезапускают Xray и не печатают чужие ссылки.
# add добавляет одного клиента на общий выход и перезапускает Xray
# только после успешной проверки. Иначе прежний файл остаётся.
# refresh заново собирает конфиг входа из cascade.json и не трогает ключи.
set -euo pipefail

SOURCE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
if [[ -f "$SOURCE_DIR/lib/common.sh" ]]; then
  SCRIPT_DIR="$SOURCE_DIR"
  # shellcheck source=lib/common.sh
  source "$SCRIPT_DIR/lib/common.sh"
elif [[ -f /usr/local/lib/cascade/common.sh ]]; then
  SCRIPT_DIR="/usr/local/lib/cascade"
  # shellcheck source=/usr/local/lib/cascade/common.sh
  source /usr/local/lib/cascade/common.sh
else
  echo "Остановка: нет common.sh" >&2
  exit 1
fi

usage() {
  echo "Использование: keys.sh list | show ИМЯ | add ИМЯ | refresh" >&2
  exit 1
}

require_root
cmd="${1:-}"
name="${2:-}"
case "$cmd" in
  list|refresh)
    [[ -z "$name" ]] || usage
    ;;
  show|add)
    [[ -n "$name" ]] || usage
    ;;
  *)
    usage
    ;;
esac

[[ -f "$XRAY_ETC/cascade.json" && -f "$XRAY_ETC/config.json" ]] || die "на этой машине нет входа каскада"
[[ -x "$XRAY_BIN" ]] || die "нет $XRAY_BIN"
require_xray_version "$XRAY_BIN" "$XRAY_VERSION"
role="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8")).get("role",""))' "$XRAY_ETC/cascade.json")"
[[ "$role" == "entry" ]] || die "keys.sh запускают на входном сервере"

if [[ "$cmd" == "list" ]]; then
  cascade_python keys-list --state "$XRAY_ETC/cascade.json"
  exit 0
fi

if [[ "$cmd" == "show" ]]; then
  cascade_python keys-show --state "$XRAY_ETC/cascade.json" --name "$name"
  exit 0
fi

if [[ "$cmd" == "refresh" ]]; then
  # Установленная копия лежит в /usr/local/lib/cascade и может быть старой.
  # Новый маршрут берётся только из папки репозитория, где рядом есть lib/cascade.py.
  [[ -f "$SCRIPT_DIR/lib/cascade.py" ]] || die "refresh запускают из папки репозитория: bash keys.sh refresh"
  umask 077
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  cascade_python render-entry \
    --state "$XRAY_ETC/cascade.json" \
    --config-out "$work/config.json"
  export XRAY_LOCATION_ASSET="$XRAY_ASSET"
  if ! "$XRAY_BIN" run -test -c "$work/config.json"; then
    die "проверка конфига не прошла, рабочий файл не изменён"
  fi
  confirm_restart
  stamp="$(date +%Y%m%d%H%M%S)"
  backup_cfg="$XRAY_ETC/config.json.before-refresh-${stamp}"
  cp -a "$XRAY_ETC/config.json" "$backup_cfg"
  restore_refresh() {
    cp -a "$backup_cfg" "$XRAY_ETC/config.json"
    secure_xray_files
    systemctl restart xray || true
  }
  install -m 600 "$work/config.json" "$XRAY_ETC/config.json"
  secure_xray_files
  if ! "$XRAY_BIN" run -test -c "$XRAY_ETC/config.json"; then
    restore_refresh
    die "проверка записанного конфига не прошла, возвращён прежний файл"
  fi
  systemctl restart xray
  sleep 1
  if ! systemctl is-active --quiet xray; then
    restore_refresh
    die "служба xray не активна, возвращён прежний конфиг"
  fi
  publish_tree
  echo "strategy=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8"))["routing"]["domainStrategy"])' "$XRAY_ETC/config.json")"
  echo "RESULT=ok"
  exit 0
fi

cascade_python validate-name --name "$name"
umask 077
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cascade_python prepare-add-profile \
  --state "$XRAY_ETC/cascade.json" \
  --name "$name" \
  --config-out "$work/config.json" \
  --state-out "$work/cascade.json" \
  --link-out "$work/client.link"

export XRAY_LOCATION_ASSET="$XRAY_ASSET"
if ! "$XRAY_BIN" run -test -c "$work/config.json"; then
  die "проверка конфига не прошла, рабочий файл не изменён"
fi

confirm_restart
stamp="$(date +%Y%m%d%H%M%S)"
backup_cfg="$XRAY_ETC/config.json.before-profile-${stamp}"
backup_state="$XRAY_ETC/cascade.json.before-profile-${stamp}"
cp -a "$XRAY_ETC/config.json" "$backup_cfg"
cp -a "$XRAY_ETC/cascade.json" "$backup_state"

restore() {
  cp -a "$backup_cfg" "$XRAY_ETC/config.json"
  cp -a "$backup_state" "$XRAY_ETC/cascade.json"
  secure_xray_files
  systemctl restart xray || true
}

install -m 600 "$work/config.json" "$XRAY_ETC/config.json"
install -m 600 "$work/cascade.json" "$XRAY_ETC/cascade.json"
secure_xray_files
if ! "$XRAY_BIN" run -test -c "$XRAY_ETC/config.json"; then
  restore
  die "проверка записанного конфига не прошла, возвращён прежний файл"
fi
systemctl restart xray
sleep 1
if ! systemctl is-active --quiet xray; then
  restore
  die "служба xray не активна, возвращён прежний конфиг"
fi

cat "$work/client.link"
echo "RESULT=ok" >&2
