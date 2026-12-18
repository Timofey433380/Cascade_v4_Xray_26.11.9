#!/usr/bin/env python3
"""Локальная проверка рукопожатия Xray 26.11.9.

Клиент с отпечатком firefox — это firefox самого ядра 26.11.9.
Он не заменяет приложение INCY: у INCY отпечаток firefox может быть старым
и без X25519MLKEM768. Отдельный прогон с hellofirefox_120 это показывает.
"""

import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import cascade  # noqa: E402

XRAY = Path(os.environ.get("XRAY_BIN", "/tmp/xray-bin/xray"))
ASSET = os.environ.get("XRAY_LOCATION_ASSET", "/tmp/xray-bin")


def free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class Handshake(unittest.TestCase):
    def setUp(self):
        if not XRAY.exists():
            self.skipTest("нет локального xray 26.11.9")
        self.procs = []
        self.logs = []
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self.stop)

    def stop(self):
        for proc in self.procs:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
        for log in self.logs:
            log.close()
        for proc in self.procs:
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()

    def start(self, config: dict, name: str) -> subprocess.Popen:
        path = Path(self.tmp.name) / name
        path.write_text(json.dumps(config), encoding="utf-8")
        log = open(Path(self.tmp.name) / f"{name}.log", "w", encoding="utf-8")
        self.logs.append(log)
        proc = subprocess.Popen(
            [str(XRAY), "run", "-c", str(path)],
            stdout=log,
            stderr=subprocess.STDOUT,
            env={"XRAY_LOCATION_ASSET": ASSET},
        )
        self.procs.append(proc)
        return proc

    def wait_port(self, port: int):
        for _ in range(50):
            if cascade.tcp_open("127.0.0.1", port, 0.2):
                return
            time.sleep(0.1)
        self.fail(f"порт {port} не открылся")

    def test_firefox_passes_and_old_firefox_does_not(self):
        exit_port = free_port()
        entry_port = free_port()
        socks_port = free_port()
        old_socks = free_port()
        exit_raw = subprocess.check_output([str(XRAY), "x25519"], text=True)
        entry_raw = subprocess.check_output([str(XRAY), "x25519"], text=True)
        exit_private, exit_public = cascade.parse_x25519(exit_raw)
        entry_private, entry_public = cascade.parse_x25519(entry_raw)
        exit_uuid = "33333333-3333-4333-8333-333333333333"
        client_uuid = "44444444-4444-4444-8444-444444444444"
        short_exit = "0011223344556677"
        short_entry = "8899aabbccddeeff"
        exit_cfg = cascade.render_exit_config(
            port=exit_port,
            private_key=exit_private,
            short_id=short_exit,
            client_uuid=exit_uuid,
        )
        exit_info = {
            "uuid": exit_uuid,
            "address": "127.0.0.1",
            "port": exit_port,
            "publicKey": exit_public,
            "shortId": short_exit,
            "sni": "github.com",
            "fingerprint": "firefox",
            "spiderX": "/",
            "fragment": "exit",
        }
        state = cascade.new_entry_state(
            entry_ipv4="203.0.113.10",
            port=entry_port,
            private_key=entry_private,
            public_key=entry_public,
            short_id=short_entry,
            exit_name="exit",
            exit_info=exit_info,
        )
        state, link = cascade.add_profile(state, "Anna")
        self.assertIn("@203.0.113.10:", link)
        self.assertNotIn("@127.0.0.1:", link)
        entry_cfg = cascade.render_entry_config(state)
        # В тесте слушаем только петлю, чтобы не открывать порт наружу.
        entry_cfg["inbounds"][0]["listen"] = "127.0.0.1"
        exit_cfg["inbounds"][0]["listen"] = "127.0.0.1"

        self.start(exit_cfg, "exit.json")
        self.wait_port(exit_port)
        self.start(entry_cfg, "entry.json")
        self.wait_port(entry_port)

        def client(port: int, fingerprint: str, filename: str) -> None:
            config = {
                "inbounds": [
                    {
                        "listen": "127.0.0.1",
                        "port": port,
                        "protocol": "socks",
                        "settings": {"udp": False},
                    }
                ],
                "outbounds": [
                    {
                        "protocol": "vless",
                        "settings": {
                            "vnext": [
                                {
                                    "address": "127.0.0.1",
                                    "port": entry_port,
                                    "users": [
                                        {
                                            "id": state["profiles"]["anna"]["uuid"],
                                            "encryption": "none",
                                        }
                                    ],
                                }
                            ]
                        },
                        "streamSettings": {
                            "network": "xhttp",
                            "security": "reality",
                            "xhttpSettings": {"path": "/", "mode": "auto"},
                            "realitySettings": {
                                "serverName": "github.com",
                                "fingerprint": fingerprint,
                                "publicKey": entry_public,
                                "shortId": short_entry,
                                "spiderX": "/",
                            },
                        },
                    }
                ],
            }
            self.start(config, filename)
            self.wait_port(port)

        client(socks_port, "firefox", "client-firefox.json")

        def fetch(port: int, url: str, timeout: str) -> subprocess.CompletedProcess:
            return subprocess.run(
                [
                    "curl",
                    "-fsS",
                    "--max-time",
                    timeout,
                    "--socks5-hostname",
                    f"127.0.0.1:{port}",
                    url,
                ],
                text=True,
                capture_output=True,
            )

        abroad = fetch(socks_port, "https://example.com/", "20")
        self.assertEqual(abroad.returncode, 0, abroad.stderr)
        self.assertIn("Example Domain", abroad.stdout)
        domestic = fetch(socks_port, "https://ya.ru/", "20")
        self.assertEqual(domestic.returncode, 0, domestic.stderr)
        entry_log = (Path(self.tmp.name) / "entry.json.log").read_text(encoding="utf-8")
        self.assertIn("[direct]", entry_log)
        self.assertIn("[to-exit]", entry_log)

        client(old_socks, "hellofirefox_120", "client-old.json")
        old = fetch(old_socks, "https://example.com/", "12")
        self.assertNotEqual(old.returncode, 0)


if __name__ == "__main__":
    unittest.main()
