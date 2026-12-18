# Общие функции установщика. Это не отдельная команда.
# Версию Xray не сверяют через grep в конвейере: при pipefail такой конвейер
# ложно падает, даже когда строка версии на месте.

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  echo "Этот файл подключают скрипты каскада." >&2
  exit 1
fi

if [[ -z "${SCRIPT_DIR:-}" ]]; then
  SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[1]}")" && pwd)
fi

XRAY_VERSION="26.11.9"
XRAY_ZIP_SHA256="b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82"
XRAY_ETC="${XRAY_ETC:-/usr/local/etc/xray}"
XRAY_ASSET="${XRAY_ASSET:-/usr/local/share/xray}"
XRAY_BIN="${XRAY_BIN:-/usr/local/bin/xray}"

die() {
  echo "Остановка: $*" >&2
  exit 1
}

require_root() {
  [[ "$(id -u)" -eq 0 ]] || die "запускайте от root: sudo bash $(basename "$0")"
}

valid_ipv4() {
  local ip="$1" octet
  [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  for octet in "${BASH_REMATCH[@]:1:4}"; do
    ((10#$octet <= 255)) || return 1
    [[ "$octet" == "0" || "${octet:0:1}" != "0" ]] || return 1
  done
  [[ "$ip" != *:* ]] || return 1
}

valid_port() {
  [[ "$1" =~ ^[0-9]+$ ]] || return 1
  ((10#$1 >= 1 && 10#$1 <= 65535 && 10#$1 != 80)) || return 1
}

cascade_present() {
  local dir="$1"
  [[ -e "$dir/config.json" || -e "$dir/cascade.json" || -e "$dir/.cascade-installed" ]]
}

xray_version_matches() {
  local text="$1" expected="$2" first prefix
  first="${text%%$'\n'*}"
  prefix="Xray ${expected}"
  [[ "$first" == "$prefix" || "$first" == "$prefix "* ]]
}

require_xray_version() {
  local bin="$1" expected="$2" text
  text="$("$bin" version 2>&1)" || die "команда xray version не выполнилась"
  if ! xray_version_matches "$text" "$expected"; then
    die "нужно ядро Xray ${expected}, сейчас: ${text%%$'\n'*}"
  fi
}

cascade_python() {
  local lib
  if [[ -f "$SCRIPT_DIR/lib/cascade.py" ]]; then
    lib="$SCRIPT_DIR/lib/cascade.py"
  elif [[ -f /usr/local/lib/cascade/cascade.py ]]; then
    lib="/usr/local/lib/cascade/cascade.py"
  else
    die "нет файла cascade.py рядом со скриптом"
  fi
  python3 "$lib" "$@"
}

prompt_value() {
  local __var="$1" text="$2" default="${3:-}" reply
  if [[ -n "$default" ]]; then
    read -rp "$text [$default]: " reply
    reply="${reply//$'\r'/}"
    printf -v "$__var" '%s' "${reply:-$default}"
  else
    while true; do
      read -rp "$text: " reply
      reply="${reply//$'\r'/}"
      if [[ -n "$reply" ]]; then
        printf -v "$__var" '%s' "$reply"
        return
      fi
      echo "Пустое значение не подходит."
    done
  fi
}

detect_ipv4() {
  local ip
  ip="$(curl -4 -fsS --max-time 10 https://ipv4.icanhazip.com 2>/dev/null || true)"
  ip="${ip//$'\r'/}"
  ip="${ip//$'\n'/}"
  if valid_ipv4 "$ip"; then
    printf '%s' "$ip"
    return 0
  fi
  return 1
}

ask_ipv4() {
  local __var="$1" text="$2" preset="${3:-}" reply
  if [[ -n "$preset" ]]; then
    read -rp "$text [$preset]: " reply
    reply="${reply//$'\r'/}"
    reply="${reply:-$preset}"
  else
    while true; do
      read -rp "$text: " reply
      reply="${reply//$'\r'/}"
      if valid_ipv4 "$reply"; then
        printf -v "$__var" '%s' "$reply"
        return
      fi
      echo "Нужен IPv4."
    done
  fi
  valid_ipv4 "$reply" || die "нужен IPv4, получено: $reply"
  printf -v "$__var" '%s' "$reply"
}

ufw_active() {
  local status
  command -v ufw >/dev/null 2>&1 || return 1
  status="$(ufw status 2>/dev/null || true)"
  case "$status" in
    *"Status: active"*) return 0 ;;
    *) return 1 ;;
  esac
}

install_packages() {
  echo "Ставлю пакеты."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y curl ca-certificates python3 unzip
}

enable_bbr() {
  local current
  current="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)"
  if [[ "$current" == "bbr" ]]; then
    return 0
  fi
  mkdir -p /etc/sysctl.d
  printf '%s\n' 'net.core.default_qdisc=fq' 'net.ipv4.tcp_congestion_control=bbr' \
    > /etc/sysctl.d/99-cascade-bbr.conf
  sysctl -w net.core.default_qdisc=fq >/dev/null
  sysctl -w net.ipv4.tcp_congestion_control=bbr >/dev/null
}

install_xray_binary() {
  local tmp zip got
  echo "Ставлю ядро Xray ${XRAY_VERSION}."
  tmp="$(mktemp -d)"
  zip="$tmp/Xray-linux-64.zip"
  curl -fsSL -o "$zip" \
    "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/Xray-linux-64.zip"
  got="$(sha256sum "$zip")"
  got="${got%% *}"
  if [[ "$got" != "$XRAY_ZIP_SHA256" ]]; then
    rm -rf "$tmp"
    die "контрольная сумма ядра не совпала"
  fi
  unzip -qo "$zip" xray -d "$tmp"
  install -m 755 "$tmp/xray" "$XRAY_BIN"
  rm -rf "$tmp"
  hash -r
  require_xray_version "$XRAY_BIN" "$XRAY_VERSION"
}

install_systemd_unit() {
  if ! id xray >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin xray
  fi
  cat > /etc/systemd/system/xray.service << 'EOF'
[Unit]
Description=Xray Service
Documentation=https://github.com/XTLS/Xray-core
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
User=xray
Group=xray
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ExecStart=/usr/local/bin/xray run -c /usr/local/etc/xray/config.json
Restart=on-failure
RestartPreventExitStatus=23
LimitNPROC=10000
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
}

install_geo_tool() {
  mkdir -p /usr/local/lib/cascade
  install -m 755 "$SCRIPT_DIR/geo-update.sh" /usr/local/lib/cascade/geo-update.sh
}

publish_tree() {
  local lib_src="$SCRIPT_DIR"
  mkdir -p /usr/local/lib/cascade /usr/local/bin
  if [[ -f "$lib_src/lib/cascade.py" ]]; then
    install -m 644 "$lib_src/lib/cascade.py" /usr/local/lib/cascade/cascade.py
    install -m 644 "$lib_src/lib/common.sh" /usr/local/lib/cascade/common.sh
  fi
  install_geo_tool
  install -m 755 "$lib_src/keys.sh" /usr/local/bin/keys.sh
  install -m 755 "$lib_src/add-exit.sh" /usr/local/bin/add-exit.sh
}

install_geo_cron() {
  cat > /etc/cron.d/cascade-geo << 'EOF'
PATH=/usr/sbin:/usr/bin:/sbin:/bin
17 */6 * * * root /usr/local/lib/cascade/geo-update.sh
EOF
  chmod 644 /etc/cron.d/cascade-geo
}

secure_xray_files() {
  mkdir -p "$XRAY_ETC"
  chown root:xray "$XRAY_ETC" "$XRAY_ETC/config.json"
  chmod 750 "$XRAY_ETC"
  chmod 640 "$XRAY_ETC/config.json"
  if [[ -f "$XRAY_ETC/cascade.json" ]]; then
    chown root:root "$XRAY_ETC/cascade.json"
    chmod 600 "$XRAY_ETC/cascade.json"
  fi
}

port_is_free() {
  local port="$1"
  command -v ss >/dev/null 2>&1 || return 0
  ! ss -lntH | awk '{print $4}' | awk -v port="$port" '
    {
      n = split($0, a, ":")
      if (a[n] == port) found = 1
    }
    END { exit found ? 0 : 1 }
  '
}

confirm_restart() {
  echo "Перезапуск Xray обрывает текущие сессии примерно на секунду." >&2
  if [[ "${CASCADE_YES:-}" == "1" ]]; then
    return 0
  fi
  read -rp "Enter продолжает, Ctrl+C отменяет. " _
}
