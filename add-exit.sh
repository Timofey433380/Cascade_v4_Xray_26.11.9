#!/bin/bash
# Новый выход на уже работающем входе 26.11.9.
# Существующие UUID и выходы не меняет. TCP проверяет до записи.
# Если проверка конфига не прошла, прежний файл остаётся.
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

require_root
[[ -f "$XRAY_ETC/config.json" && -f "$XRAY_ETC/cascade.json" ]] || die "на этой машине нет входа каскада. Для пустой машины запускают entry.sh."
[[ -x "$XRAY_BIN" ]] || die "нет $XRAY_BIN"
require_xray_version "$XRAY_BIN" "$XRAY_VERSION"

role="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8")).get("role",""))' "$XRAY_ETC/cascade.json")"
[[ "$role" == "entry" ]] || die "add-exit.sh запускают на входном сервере, не на выходе."

umask 077
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if [[ -n "${CASCADE_EXIT_LINK:-}" ]]; then
  printf '%s\n' "$CASCADE_EXIT_LINK" > "$work/exit.link"
else
  echo "Текущие профили и общий выход не меняются."
  prompt_value EXIT_LINK "Ссылка выходного сервера"
  printf '%s\n' "$EXIT_LINK" > "$work/exit.link"
fi
cascade_python inspect-exit-link --link-file "$work/exit.link" > "$work/inspect.txt"
mapfile -t inspected < "$work/inspect.txt"
EXIT_ADDRESS="${inspected[0]}"
EXIT_PORT="${inspected[1]}"
EXIT_FRAGMENT="${inspected[2]:-}"

if [[ -n "${CASCADE_EXIT_NAME:-}" ]]; then
  EXIT_NAME="$CASCADE_EXIT_NAME"
elif [[ -n "$EXIT_FRAGMENT" ]]; then
  prompt_value EXIT_NAME "Имя выхода" "$EXIT_FRAGMENT"
else
  prompt_value EXIT_NAME "Имя выхода"
fi
cascade_python validate-name --name "$EXIT_NAME"

if [[ -n "${CASCADE_PROFILE_NAME:-}" ]]; then
  PROFILE_NAME="$CASCADE_PROFILE_NAME"
else
  prompt_value PROFILE_NAME "Имя профиля"
fi
cascade_python validate-name --name "$PROFILE_NAME"

echo "Проверяю TCP до ${EXIT_ADDRESS}:${EXIT_PORT} до записи конфига."
cascade_python tcp-check --host "$EXIT_ADDRESS" --port "$EXIT_PORT"

cascade_python prepare-add-exit \
  --state "$XRAY_ETC/cascade.json" \
  --link-file "$work/exit.link" \
  --exit-name "$EXIT_NAME" \
  --profile-name "$PROFILE_NAME" \
  --config-out "$work/config.json" \
  --state-out "$work/cascade.json"

export XRAY_LOCATION_ASSET="$XRAY_ASSET"
if ! "$XRAY_BIN" run -test -c "$work/config.json"; then
  die "проверка конфига не прошла, рабочий файл не изменён"
fi

confirm_restart
stamp="$(date +%Y%m%d%H%M%S)"
backup_cfg="$XRAY_ETC/config.json.before-${stamp}"
backup_state="$XRAY_ETC/cascade.json.before-${stamp}"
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

echo "Выход ${EXIT_NAME} записан. Профиль ${PROFILE_NAME} ведёт на него." >&2
echo "Ссылку печатает: keys.sh show ${PROFILE_NAME}" >&2
echo "Прежние UUID и выходы не менялись. Копия: $backup_cfg" >&2
echo "xray=${XRAY_VERSION}" >&2
echo "active=$(systemctl is-active xray)" >&2
echo "RESULT=ok" >&2
