#!/usr/bin/env python3
"""Сборка конфигов каскада Xray 26.11.9.

Секреты сюда не записываются: ключи приходят из файла вывода `xray x25519`
и из ссылки выхода уже на сервере.
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import re
import secrets
import socket
import sys
import uuid
import urllib.parse
from copy import deepcopy
from pathlib import Path

XRAY_VERSION = "26.11.9"
SNI = "github.com"
FINGERPRINT = "firefox"
FLOW_VISION = "xtls-rprx-vision"
NAME_RE = re.compile(r"^[A-Za-z0-9-]{4,}$")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
RU_DOMAINS = [
    r"regexp:.*\.ru$",
    r"regexp:.*\.su$",
    r"regexp:.*\.xn--p1ai$",
    r"regexp:.*\.рф$",
]


class CascadeError(Exception):
    pass


def validate_name(name: str) -> str:
    if not isinstance(name, str) or NAME_RE.fullmatch(name) is None:
        raise CascadeError(
            "имя: от 4 символов, только латиница, цифры и дефис, без пробелов и без #"
        )
    return name


def same_name(left: str, right: str) -> bool:
    return left.casefold() == right.casefold()


def valid_ipv4(value: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(value)
    except (ipaddress.AddressValueError, ValueError):
        return False
    return str(addr) == value


def valid_port(value: int) -> bool:
    return isinstance(value, int) and 1 <= value <= 65535 and value != 80


def require_port(value: int) -> int:
    if value == 80:
        raise CascadeError("порт 80 не открываем и не слушаем")
    if not isinstance(value, int) or not 1 <= value <= 65535:
        raise CascadeError("порт должен быть от 1 до 65535")
    return value


def _b64_32(value: str, label: str) -> str:
    if not value or any(ch.isspace() for ch in value):
        raise CascadeError(f"пустое поле {label}")
    pad = "=" * ((4 - len(value) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(value + pad)
    except ValueError as exc:
        raise CascadeError(f"поле {label} не похоже на ключ Reality") from exc
    if len(raw) != 32:
        raise CascadeError(f"поле {label} должно быть ключом 32 байта")
    return value


def _short_id(value: str) -> str:
    if not re.fullmatch(r"[0-9a-fA-F]{2,16}", value) or len(value) % 2:
        raise CascadeError("shortId: чётное число hex-символов, от 2 до 16")
    return value.lower()


def one_ascii_line(text: str) -> str:
    if not isinstance(text, str):
        raise CascadeError("ссылка выхода должна быть одной строкой ASCII")
    line = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not line or "\n" in line or any(ord(ch) < 33 or ord(ch) > 126 for ch in line):
        raise CascadeError("ссылка выхода должна быть одной строкой ASCII")
    return line


def parse_x25519(text: str) -> tuple[str, str]:
    """Принимает оба вида вывода xray x25519.

    Публичный ключ может называться Password, Password (PublicKey),
    Public key или PublicKey. Строка Hash32 ключом не является.
    """
    private = None
    public = None
    for raw in text.splitlines():
        line = raw.strip()
        if ":" not in line:
            continue
        label, value = line.split(":", 1)
        value = value.strip()
        if not value or any(ch.isspace() for ch in value):
            continue
        base = label.split("(", 1)[0].strip().casefold().replace(" ", "")
        if base == "privatekey":
            private = value
        elif base in {"password", "publickey"}:
            public = value
    if not private or not public:
        raise CascadeError(
            "в выводе xray x25519 нет пары ключей "
            "(ожидались PrivateKey и Password либо Password (PublicKey))"
        )
    return _b64_32(private, "privateKey"), _b64_32(public, "publicKey")


def xray_version_matches(text: str, expected: str = XRAY_VERSION) -> bool:
    """Сверка версии без grep и без конвейера.

    Совпадает первая строка вида `Xray 26.11.9 ...`.
    `Xray 26.11.90` к версии 26.11.9 не относится.
    """
    if not text:
        return False
    first = text.splitlines()[0].strip()
    prefix = f"Xray {expected}"
    return first == prefix or first.startswith(prefix + " ")


def _query(rest: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for pair in rest.split("&"):
        if not pair or "=" not in pair:
            continue
        key, value = pair.split("=", 1)
        parsed[urllib.parse.unquote(key)] = urllib.parse.unquote(value)
    return parsed


def parse_exit_link(link: str) -> dict:
    line = one_ascii_line(link)
    if not line.startswith("vless://"):
        raise CascadeError("нужна одна ссылка vless://")
    rest = line[8:]
    fragment = ""
    if "#" in rest:
        rest, fragment = rest.split("#", 1)
        fragment = urllib.parse.unquote(fragment)
    if rest.count("@") != 1:
        raise CascadeError("в ссылке выхода не читается адрес")
    user, rest = rest.split("@", 1)
    if UUID_RE.fullmatch(user) is None:
        raise CascadeError("в ссылке выхода нет UUID")
    hostport, _, query = rest.partition("?")
    if hostport.startswith("["):
        raise CascadeError("в ссылке выхода нужен IPv4, не IPv6")
    if hostport.count(":") != 1:
        raise CascadeError("в ссылке выхода не читается порт")
    address, port_s = hostport.rsplit(":", 1)
    if not valid_ipv4(address):
        raise CascadeError("в ссылке выхода нужен IPv4")
    try:
        port = int(port_s)
    except ValueError as exc:
        raise CascadeError("в ссылке выхода не читается порт") from exc
    require_port(port)
    fields = _query(query)
    expect = {
        "security": "reality",
        "type": "tcp",
        "flow": FLOW_VISION,
        "fp": FINGERPRINT,
        "sni": SNI,
    }
    for key, wanted in expect.items():
        if fields.get(key) != wanted:
            raise CascadeError(f"в ссылке выхода поле {key} должно быть {wanted}")
    if fields.get("encryption") not in (None, "none"):
        raise CascadeError("в ссылке выхода encryption должен быть none")
    public_key = _b64_32(fields.get("pbk", ""), "pbk")
    short_id = _short_id(fields.get("sid", ""))
    spider = urllib.parse.unquote(fields.get("spx") or "/")
    if not spider.startswith("/"):
        raise CascadeError("в ссылке выхода spx должен начинаться с /")
    if fragment and NAME_RE.fullmatch(fragment) is None:
        fragment = ""
    return {
        "uuid": user.lower(),
        "address": address,
        "port": port,
        "publicKey": public_key,
        "shortId": short_id,
        "sni": SNI,
        "fingerprint": FINGERPRINT,
        "spiderX": spider,
        "fragment": fragment,
    }


def tcp_open(host: str, port: int, timeout: float = 5.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout):
            return True
    except OSError:
        return False


def build_client_link(
    *,
    client_uuid: str,
    entry_ipv4: str,
    port: int,
    public_key: str,
    short_id: str,
    name: str,
) -> str:
    """Клиентская ссылка. Адрес в ней — IPv4 входа, flow пустой."""
    if not valid_ipv4(entry_ipv4):
        raise CascadeError("в клиентской ссылке нужен IPv4 входа")
    require_port(port)
    validate_name(name)
    if UUID_RE.fullmatch(client_uuid) is None:
        raise CascadeError("у профиля нет UUID")
    query = (
        "security=reality&path=%2F&host=&mode=auto"
        f"&sni={SNI}&fp={FINGERPRINT}&pbk={public_key}&sid={short_id}"
        "&spx=/&type=xhttp&encryption=none"
    )
    if "flow=" in query:
        raise CascadeError("в клиентской ссылке flow должен остаться пустым")
    return f"vless://{client_uuid}@{entry_ipv4}:{port}?{query}#{name}"


def build_exit_link(
    *,
    client_uuid: str,
    exit_ipv4: str,
    port: int,
    public_key: str,
    short_id: str,
    name: str,
) -> str:
    validate_name(name)
    if not valid_ipv4(exit_ipv4):
        raise CascadeError("в ссылке выхода нужен IPv4 выхода")
    require_port(port)
    query = (
        f"security=reality&sni={SNI}&fp={FINGERPRINT}&pbk={public_key}"
        f"&sid={short_id}&spx=/&type=tcp&flow={FLOW_VISION}&encryption=none"
    )
    return f"vless://{client_uuid}@{exit_ipv4}:{port}?{query}#{name}"


def exit_tag(name: str) -> str:
    return "to-" + name.casefold()


def _freedom() -> dict:
    # В 26.11.9 поле freedom.domainStrategy устарело и переносится в sockopt.
    # UseIPv4 остаётся: прямой выход резолвит только IPv4.
    return {
        "tag": "direct",
        "protocol": "freedom",
        "streamSettings": {"sockopt": {"domainStrategy": "UseIPv4"}},
    }


def _block() -> dict:
    return {"tag": "block", "protocol": "blackhole"}


def _dns() -> dict:
    return {"queryStrategy": "UseIPv4", "servers": ["localhost"]}


def _sniffing() -> dict:
    return {
        "enabled": True,
        "destOverride": ["http", "tls", "quic"],
        "routeOnly": False,
    }


def _reality_server(private_key: str, short_id: str) -> dict:
    return {
        "show": False,
        "dest": f"{SNI}:443",
        "xver": 0,
        "serverNames": [SNI, "www.github.com"],
        "privateKey": private_key,
        "minClientVer": "",
        "maxClientVer": "",
        "maxTimeDiff": 0,
        "shortIds": [short_id],
    }


def render_exit_config(
    *,
    port: int,
    private_key: str,
    short_id: str,
    client_uuid: str,
) -> dict:
    require_port(port)
    return {
        "log": {"loglevel": "warning"},
        "dns": _dns(),
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {
                    "type": "field",
                    "domain": ["geosite:category-ads-all"],
                    "outboundTag": "block",
                },
                {
                    "type": "field",
                    "network": "tcp,udp",
                    "outboundTag": "direct",
                },
            ],
        },
        "inbounds": [
            {
                "listen": "0.0.0.0",
                "port": port,
                "protocol": "vless",
                "settings": {
                    "clients": [
                        {
                            "id": client_uuid,
                            "email": "cascade",
                            "flow": FLOW_VISION,
                        }
                    ],
                    "decryption": "none",
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": _reality_server(private_key, short_id),
                },
                "sniffing": _sniffing(),
            }
        ],
        "outbounds": [_freedom(), _block()],
    }


def _vless_exit_outbound(exit_obj: dict) -> dict:
    return {
        "protocol": "vless",
        "tag": exit_tag(exit_obj["name"]),
        "settings": {
            "vnext": [
                {
                    "address": exit_obj["address"],
                    "port": exit_obj["port"],
                    "users": [
                        {
                            "id": exit_obj["uuid"],
                            "encryption": "none",
                            "flow": FLOW_VISION,
                        }
                    ],
                }
            ]
        },
        "streamSettings": {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "serverName": exit_obj["sni"],
                "fingerprint": exit_obj["fingerprint"],
                "publicKey": exit_obj["publicKey"],
                "shortId": exit_obj["shortId"],
                "spiderX": exit_obj["spiderX"],
            },
            "tcpSettings": {"header": {"type": "none"}},
        },
    }


def _find_exit(state: dict, name: str) -> dict:
    for item in state["exits"].values():
        if same_name(item["name"], name):
            return item
    raise CascadeError(f"выход {name} не найден")


def _find_profile(state: dict, name: str) -> dict | None:
    for item in state["profiles"].values():
        if same_name(item["name"], name):
            return item
    return None


def routing_rules(state: dict) -> list[dict]:
    common = _find_exit(state, state["commonExit"])
    rules = [
        {
            "type": "field",
            "domain": ["geosite:category-ads-all"],
            "outboundTag": "block",
        },
        {
            "type": "field",
            "domain": list(RU_DOMAINS),
            "outboundTag": "direct",
        },
        {
            "type": "field",
            "ip": ["geoip:ru"],
            "outboundTag": "direct",
        },
    ]
    for key in state["profiles"]:
        profile = state["profiles"][key]
        if not same_name(profile["exit"], common["name"]):
            rules.append(
                {
                    "type": "field",
                    "user": [profile["name"]],
                    "outboundTag": exit_tag(profile["exit"]),
                }
            )
    rules.append(
        {
            "type": "field",
            "network": "tcp,udp",
            "outboundTag": exit_tag(common["name"]),
        }
    )
    network_at = [i for i, rule in enumerate(rules) if "network" in rule]
    if network_at != [len(rules) - 1]:
        raise CascadeError("общее правило network должно быть единственным и последним")
    return rules


def render_entry_config(state: dict) -> dict:
    if state.get("role") != "entry":
        raise CascadeError("это состояние не входного сервера")
    reality = state["reality"]
    clients = []
    for key in state["profiles"]:
        profile = state["profiles"][key]
        clients.append(
            {"id": profile["uuid"], "email": profile["name"], "flow": ""}
        )
    outbounds = [_freedom(), _block()]
    for key in state["exits"]:
        outbounds.append(_vless_exit_outbound(state["exits"][key]))
    config = {
        "log": {"loglevel": "warning"},
        "dns": _dns(),
        "routing": {
            # IPIfNonMatch резолвит домен только если ни одно правило не совпало.
            # Последнее правило network совпадает всегда, поэтому geoip:ru
            # не видит адрес домена вроде cdn1.ozonusercontent.com.
            # Сниффинг при routeOnly false подменяет российский IP этим доменом,
            # и запрос уходит на зарубежный выход. IPOnDemand резолвит домен
            # на правиле geoip:ru до общего правила.
            "domainStrategy": "IPOnDemand",
            "rules": routing_rules(state),
        },
        "inbounds": [
            {
                "listen": "0.0.0.0",
                "port": state["clientPort"],
                "protocol": "vless",
                "settings": {"clients": clients, "decryption": "none"},
                "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "xhttpSettings": {"path": "/", "mode": "auto"},
                    "realitySettings": _reality_server(
                        reality["privateKey"], reality["shortId"]
                    ),
                },
                "sniffing": _sniffing(),
            }
        ],
        "outbounds": outbounds,
    }
    _assert_entry_config(config, state)
    return config


def _assert_entry_config(config: dict, state: dict) -> None:
    if config["routing"]["domainStrategy"] != "IPOnDemand":
        raise CascadeError("domainStrategy маршрута должен быть IPOnDemand")
    freedom = next(item for item in config["outbounds"] if item["tag"] == "direct")
    strategy = freedom["streamSettings"]["sockopt"]["domainStrategy"]
    if strategy != "UseIPv4":
        raise CascadeError("freedom должен резолвить только IPv4")
    if config["dns"]["queryStrategy"] != "UseIPv4":
        raise CascadeError("DNS должен запрашивать только IPv4")
    rules = config["routing"]["rules"]
    if rules[0]["outboundTag"] != "block":
        raise CascadeError("реклама должна блокироваться первым правилом")
    blob = json.dumps(config)
    if "AsIs" in blob:
        raise CascadeError("domainStrategy AsIs больше не используется")
    inbound = config["inbounds"][0]
    if inbound["listen"] != "0.0.0.0":
        raise CascadeError("вход слушает только IPv4")
    if inbound["streamSettings"]["network"] != "xhttp":
        raise CascadeError("клиентский вход должен быть XHTTP")
    for client in inbound["settings"]["clients"]:
        if client.get("flow") not in ("", None):
            raise CascadeError("flow клиента должен быть пустым")
    common = _find_exit(state, state["commonExit"])
    if rules[-1].get("outboundTag") != exit_tag(common["name"]):
        raise CascadeError("общее правило должно вести на общий выход")


def new_entry_state(
    *,
    entry_ipv4: str,
    port: int,
    private_key: str,
    public_key: str,
    short_id: str,
    exit_name: str,
    exit_info: dict,
) -> dict:
    if not valid_ipv4(entry_ipv4):
        raise CascadeError("нужен IPv4 входа")
    require_port(port)
    exit_name = validate_name(exit_name)
    if entry_ipv4 == exit_info["address"]:
        raise CascadeError("IPv4 входа и адрес выхода совпали")
    return {
        "schema": 1,
        "role": "entry",
        "xrayVersion": XRAY_VERSION,
        "entryIpv4": entry_ipv4,
        "clientPort": port,
        "reality": {
            "privateKey": private_key,
            "publicKey": public_key,
            "shortId": short_id,
            "sni": SNI,
        },
        "commonExit": exit_name,
        "exits": {
            exit_name.casefold(): {
                "name": exit_name,
                "address": exit_info["address"],
                "port": exit_info["port"],
                "uuid": exit_info["uuid"],
                "publicKey": exit_info["publicKey"],
                "shortId": exit_info["shortId"],
                "sni": exit_info["sni"],
                "fingerprint": exit_info["fingerprint"],
                "spiderX": exit_info["spiderX"],
            }
        },
        "profiles": {},
    }


def _snapshot(state: dict) -> tuple[dict, dict, str]:
    profiles = {item["name"]: item["uuid"] for item in state["profiles"].values()}
    exits = {
        item["name"]: (item["uuid"], item["address"], item["port"])
        for item in state["exits"].values()
    }
    return profiles, exits, state["commonExit"]


def _ensure_unchanged(before: dict, after: dict, *, allow_new_profile: str = "", allow_new_exit: str = "") -> None:
    old_profiles, old_exits, old_common = _snapshot(before)
    new_profiles, new_exits, new_common = _snapshot(after)
    if new_common != old_common:
        raise CascadeError("общий выход изменился")
    for name, old_uuid in old_profiles.items():
        if new_profiles.get(name) != old_uuid:
            raise CascadeError("изменился UUID существующего профиля")
    for name, old_value in old_exits.items():
        if new_exits.get(name) != old_value:
            raise CascadeError("изменился существующий выход")
    extra_profiles = set(new_profiles) - set(old_profiles)
    extra_exits = set(new_exits) - set(old_exits)
    if allow_new_profile:
        extra_profiles.discard(allow_new_profile)
    if allow_new_exit:
        extra_exits.discard(allow_new_exit)
    if extra_profiles or extra_exits:
        raise CascadeError("появился лишний профиль или выход")


def add_profile(state: dict, name: str) -> tuple[dict, str]:
    """Один клиент на общий выход. Чужие UUID и выходы не меняются."""
    name = validate_name(name)
    if _find_profile(state, name) is not None:
        raise CascadeError(f"профиль {name} уже есть")
    common = _find_exit(state, state["commonExit"])
    updated = deepcopy(state)
    client_uuid = str(uuid.uuid4())
    updated["profiles"][name.casefold()] = {
        "name": name,
        "uuid": client_uuid,
        "exit": common["name"],
    }
    _ensure_unchanged(state, updated, allow_new_profile=name)
    link = show_link(updated, name)
    if f"@{updated['entryIpv4']}:" not in link:
        raise CascadeError("в клиентской ссылке оказался не адрес входа")
    if f"@{common['address']}:" in link:
        raise CascadeError("в клиентскую ссылку попал адрес выхода")
    return updated, link


def add_exit(state: dict, exit_name: str, profile_name: str, exit_info: dict) -> dict:
    """Новый выход и один профиль на него. Прежние UUID и выходы не меняются."""
    exit_name = validate_name(exit_name)
    profile_name = validate_name(profile_name)
    if any(same_name(item["name"], exit_name) for item in state["exits"].values()):
        raise CascadeError(f"выход {exit_name} уже есть")
    if _find_profile(state, profile_name) is not None:
        raise CascadeError(f"профиль {profile_name} уже есть")
    for item in state["exits"].values():
        if item["address"] == exit_info["address"] and item["port"] == exit_info["port"]:
            raise CascadeError("этот адрес выхода уже подключён")
    updated = deepcopy(state)
    updated["exits"][exit_name.casefold()] = {
        "name": exit_name,
        "address": exit_info["address"],
        "port": exit_info["port"],
        "uuid": exit_info["uuid"],
        "publicKey": exit_info["publicKey"],
        "shortId": exit_info["shortId"],
        "sni": exit_info["sni"],
        "fingerprint": exit_info["fingerprint"],
        "spiderX": exit_info["spiderX"],
    }
    updated["profiles"][profile_name.casefold()] = {
        "name": profile_name,
        "uuid": str(uuid.uuid4()),
        "exit": exit_name,
    }
    _ensure_unchanged(
        state,
        updated,
        allow_new_profile=profile_name,
        allow_new_exit=exit_name,
    )
    render_entry_config(updated)
    return updated


def list_rows(state: dict) -> list[tuple[str, str, str]]:
    rows = []
    for key in state["profiles"]:
        profile = state["profiles"][key]
        exit_obj = _find_exit(state, profile["exit"])
        rows.append((profile["name"], exit_obj["name"], exit_obj["address"]))
    return rows


def format_list(state: dict) -> str:
    lines = ["профиль | выход | адрес"]
    rows = list_rows(state)
    if not rows:
        lines.append("профилей нет")
        return "\n".join(lines)
    for profile_name, exit_name, address in rows:
        lines.append(f"{profile_name} | {exit_name} | {address}")
    return "\n".join(lines)


def show_link(state: dict, name: str) -> str:
    profile = _find_profile(state, name)
    if profile is None:
        raise CascadeError(f"профиль {name} не найден")
    exit_obj = _find_exit(state, profile["exit"])
    link = build_client_link(
        client_uuid=profile["uuid"],
        entry_ipv4=state["entryIpv4"],
        port=state["clientPort"],
        public_key=state["reality"]["publicKey"],
        short_id=state["reality"]["shortId"],
        name=profile["name"],
    )
    if f"@{exit_obj['address']}:" in link:
        raise CascadeError("в клиентскую ссылку попал адрес выхода")
    return link


def dump_json(path: Path, payload: dict) -> None:
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    path.chmod(0o600)


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _die(message: str) -> None:
    print(f"Остановка: {message}", file=sys.stderr)
    raise SystemExit(1)


def _read_link(path: str) -> str:
    return Path(path).read_text(encoding="utf-8")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="cascade.py")
    sub = parser.add_subparsers(dest="cmd", required=True)

    inspect = sub.add_parser("inspect-exit-link")
    inspect.add_argument("--link-file", required=True)

    tcp = sub.add_parser("tcp-check")
    tcp.add_argument("--host", required=True)
    tcp.add_argument("--port", type=int, required=True)
    tcp.add_argument("--timeout", type=float, default=5.0)

    write_exit = sub.add_parser("write-exit")
    write_exit.add_argument("--x25519-file", required=True)
    write_exit.add_argument("--port", type=int, required=True)
    write_exit.add_argument("--public-ip", required=True)
    write_exit.add_argument("--name", required=True)
    write_exit.add_argument("--config-out", required=True)
    write_exit.add_argument("--state-out", required=True)
    write_exit.add_argument("--link-out", required=True)

    write_entry = sub.add_parser("write-entry")
    write_entry.add_argument("--x25519-file", required=True)
    write_entry.add_argument("--link-file", required=True)
    write_entry.add_argument("--port", type=int, required=True)
    write_entry.add_argument("--public-ip", required=True)
    write_entry.add_argument("--exit-name", required=True)
    write_entry.add_argument("--config-out", required=True)
    write_entry.add_argument("--state-out", required=True)

    prepare_exit = sub.add_parser("prepare-add-exit")
    prepare_exit.add_argument("--state", required=True)
    prepare_exit.add_argument("--link-file", required=True)
    prepare_exit.add_argument("--exit-name", required=True)
    prepare_exit.add_argument("--profile-name", required=True)
    prepare_exit.add_argument("--config-out", required=True)
    prepare_exit.add_argument("--state-out", required=True)

    render_entry = sub.add_parser("render-entry")
    render_entry.add_argument("--state", required=True)
    render_entry.add_argument("--config-out", required=True)

    prepare_profile = sub.add_parser("prepare-add-profile")
    prepare_profile.add_argument("--state", required=True)
    prepare_profile.add_argument("--name", required=True)
    prepare_profile.add_argument("--config-out", required=True)
    prepare_profile.add_argument("--state-out", required=True)
    prepare_profile.add_argument("--link-out", required=True)

    listing = sub.add_parser("keys-list")
    listing.add_argument("--state", required=True)

    show = sub.add_parser("keys-show")
    show.add_argument("--state", required=True)
    show.add_argument("--name", required=True)

    check_name = sub.add_parser("validate-name")
    check_name.add_argument("--name", required=True)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "validate-name":
            validate_name(args.name)
            return
        if args.cmd == "inspect-exit-link":
            info = parse_exit_link(_read_link(args.link_file))
            print(info["address"])
            print(info["port"])
            print(info["fragment"])
            return
        if args.cmd == "tcp-check":
            require_port(args.port)
            if not tcp_open(args.host, args.port, args.timeout):
                _die(f"нет TCP до {args.host}:{args.port}")
            print(f"tcp_open {args.host}:{args.port}")
            return
        if args.cmd == "write-exit":
            private, public = parse_x25519(Path(args.x25519_file).read_text(encoding="utf-8"))
            name = validate_name(args.name)
            port = require_port(args.port)
            if not valid_ipv4(args.public_ip):
                raise CascadeError("нужен внешний IPv4 этой машины")
            client_uuid = str(uuid.uuid4())
            short_id = secrets.token_hex(8)
            config = render_exit_config(
                port=port,
                private_key=private,
                short_id=short_id,
                client_uuid=client_uuid,
            )
            state = {
                "schema": 1,
                "role": "exit",
                "xrayVersion": XRAY_VERSION,
                "name": name,
                "publicIpv4": args.public_ip,
                "port": port,
            }
            link = build_exit_link(
                client_uuid=client_uuid,
                exit_ipv4=args.public_ip,
                port=port,
                public_key=public,
                short_id=short_id,
                name=name,
            )
            dump_json(Path(args.config_out), config)
            dump_json(Path(args.state_out), state)
            link_path = Path(args.link_out)
            link_path.write_text(link + "\n", encoding="ascii")
            link_path.chmod(0o600)
            return
        if args.cmd == "write-entry":
            private, public = parse_x25519(Path(args.x25519_file).read_text(encoding="utf-8"))
            info = parse_exit_link(_read_link(args.link_file))
            state = new_entry_state(
                entry_ipv4=args.public_ip,
                port=require_port(args.port),
                private_key=private,
                public_key=public,
                short_id=secrets.token_hex(8),
                exit_name=args.exit_name,
                exit_info=info,
            )
            dump_json(Path(args.config_out), render_entry_config(state))
            dump_json(Path(args.state_out), state)
            return
        if args.cmd == "prepare-add-exit":
            state = load_json(Path(args.state))
            info = parse_exit_link(_read_link(args.link_file))
            updated = add_exit(state, args.exit_name, args.profile_name, info)
            dump_json(Path(args.config_out), render_entry_config(updated))
            dump_json(Path(args.state_out), updated)
            return
        if args.cmd == "render-entry":
            state = load_json(Path(args.state))
            dump_json(Path(args.config_out), render_entry_config(state))
            return
        if args.cmd == "prepare-add-profile":
            state = load_json(Path(args.state))
            updated, link = add_profile(state, args.name)
            dump_json(Path(args.config_out), render_entry_config(updated))
            dump_json(Path(args.state_out), updated)
            link_path = Path(args.link_out)
            link_path.write_text(link + "\n", encoding="ascii")
            link_path.chmod(0o600)
            return
        if args.cmd == "keys-list":
            state = load_json(Path(args.state))
            print(format_list(state))
            return
        if args.cmd == "keys-show":
            state = load_json(Path(args.state))
            print(show_link(state, args.name))
            return
    except CascadeError as exc:
        _die(str(exc))
    except OSError as exc:
        _die(str(exc))


if __name__ == "__main__":
    main()
