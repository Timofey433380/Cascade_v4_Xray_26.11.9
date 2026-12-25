#!/usr/bin/env python3
import json
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import cascade  # noqa: E402

ENTRY_IP = "203.0.113.10"
EXIT_IP = "198.51.100.20"
# 32 байта, url-safe, без секретов боевых серверов.
PRIV = "ERERERERERERERERERERERERERERERERERERERERERE"
PUB = "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI"
EXIT_PUB = "MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM"
UID = "11111111-1111-4111-8111-111111111111"
SHORT = "aabbccddeeff0011"


def sample_exit_info():
    return {
        "uuid": UID,
        "address": EXIT_IP,
        "port": 443,
        "publicKey": EXIT_PUB,
        "shortId": SHORT,
        "sni": "github.com",
        "fingerprint": "firefox",
        "spiderX": "/",
        "fragment": "exit",
    }


def sample_state():
    return cascade.new_entry_state(
        entry_ipv4=ENTRY_IP,
        port=443,
        private_key=PRIV,
        public_key=PUB,
        short_id=SHORT,
        exit_name="exit",
        exit_info=sample_exit_info(),
    )


class Names(unittest.TestCase):
    def test_length_and_alphabet(self):
        cascade.validate_name("abcd")
        cascade.validate_name("A" * 80)
        cascade.validate_name("home-1")
        for bad in ("abc", "ab cd", "ab#cd", "имя", "ab_cd", "кириллица", ""):
            with self.assertRaises(cascade.CascadeError):
                cascade.validate_name(bad)

    def test_profile_and_exit_may_share_spelling(self):
        state = sample_state()
        state, _link = cascade.add_profile(state, "exit")
        self.assertEqual(state["profiles"]["exit"]["exit"], "exit")
        rows = cascade.list_rows(state)
        self.assertEqual(rows, [("exit", "exit", EXIT_IP)])

    def test_duplicate_profile_ignores_case(self):
        state, _link = cascade.add_profile(sample_state(), "Anna")
        with self.assertRaises(cascade.CascadeError):
            cascade.add_profile(state, "anna")


class X25519(unittest.TestCase):
    def test_password_public_key_label(self):
        text = "PrivateKey: %s\nPassword (PublicKey): %s\nHash32: ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ\n" % (
            PRIV,
            PUB,
        )
        private, public = cascade.parse_x25519(text)
        self.assertEqual(private, PRIV)
        self.assertEqual(public, PUB)

    def test_legacy_password_label(self):
        text = "PrivateKey: %s\nPassword: %s\nHash32: ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ\n" % (
            PRIV,
            PUB,
        )
        self.assertEqual(cascade.parse_x25519(text), (PRIV, PUB))

    def test_public_key_words(self):
        text = "Private key: %s\nPublic key: %s\n" % (PRIV, PUB)
        self.assertEqual(cascade.parse_x25519(text), (PRIV, PUB))
        text = "PrivateKey:%s\nPublicKey:%s\n" % (PRIV, PUB)
        self.assertEqual(cascade.parse_x25519(text), (PRIV, PUB))

    def test_hash_is_not_the_public_key(self):
        text = "PrivateKey: %s\nPassword (PublicKey): %s\nHash32: %s\n" % (PRIV, PUB, EXIT_PUB)
        _private, public = cascade.parse_x25519(text)
        self.assertEqual(public, PUB)
        self.assertNotEqual(public, EXIT_PUB)


class Version(unittest.TestCase):
    def test_exact_line(self):
        text = "Xray 26.11.9 (Xray, Penetrates Everything.)\nA unified platform\n"
        self.assertTrue(cascade.xray_version_matches(text, "26.11.9"))
        self.assertFalse(cascade.xray_version_matches(text, "26.6.27"))
        self.assertFalse(
            cascade.xray_version_matches("Xray 26.11.90 (test)\n", "26.11.9")
        )


class Links(unittest.TestCase):
    def test_one_ascii_line(self):
        good = self._link()
        parsed = cascade.parse_exit_link(good + "\n")
        self.assertEqual(parsed["address"], EXIT_IP)
        self.assertEqual(parsed["fragment"], "exit")
        self.assertEqual(parsed["spiderX"], "/")
        encoded = good.replace("spx=/", "spx=%2F")
        self.assertEqual(cascade.parse_exit_link(encoded)["spiderX"], "/")
        for bad in (
            good + "\n" + good,
            good + " ещё",
            good.replace("198.51.100.20", "выход"),
            good.replace("type=tcp", "type=xhttp"),
            good.replace("flow=xtls-rprx-vision", "flow="),
            "vless://x@[2001:db8::1]:443?security=reality",
        ):
            with self.assertRaises(cascade.CascadeError):
                cascade.parse_exit_link(bad)

    def test_client_link_uses_entry_ipv4_and_empty_flow(self):
        link = cascade.build_client_link(
            client_uuid=UID,
            entry_ipv4=ENTRY_IP,
            port=443,
            public_key=PUB,
            short_id=SHORT,
            name="Anna",
        )
        self.assertIn("@" + ENTRY_IP + ":443?", link)
        self.assertNotIn(EXIT_IP, link)
        self.assertNotIn("flow=", link)
        self.assertIn("type=xhttp", link)
        self.assertIn("fp=firefox", link)
        self.assertIn("spx=/", link)
        self.assertNotIn("spx=%2F", link)
        self.assertTrue(link.endswith("#Anna"))
        self.assertTrue(link.isascii())
        self.assertNotIn("\n", link)

    def _link(self):
        return cascade.build_exit_link(
            client_uuid=UID,
            exit_ipv4=EXIT_IP,
            port=443,
            public_key=EXIT_PUB,
            short_id=SHORT,
            name="exit",
        )


class Routing(unittest.TestCase):
    def test_entry_shape(self):
        state, link = cascade.add_profile(sample_state(), "Anna")
        config = cascade.render_entry_config(state)
        rules = config["routing"]["rules"]
        self.assertEqual(config["routing"]["domainStrategy"], "IPIfNonMatch")
        self.assertEqual(
            config["outbounds"][0]["streamSettings"]["sockopt"]["domainStrategy"],
            "UseIPv4",
        )
        self.assertNotIn("AsIs", json.dumps(config))
        network = [rule for rule in rules if "network" in rule]
        self.assertEqual(len(network), 1)
        self.assertIs(network[0], rules[-1])
        self.assertEqual(network[0]["outboundTag"], "to-exit")
        self.assertEqual(rules[0]["outboundTag"], "block")
        domains = rules[1]["domain"]
        self.assertTrue(any(item.endswith(r"\.ru$") for item in domains))
        self.assertTrue(any("рф" in item for item in domains))
        self.assertEqual(rules[2]["ip"], ["geoip:ru"])
        client = config["inbounds"][0]["settings"]["clients"][0]
        self.assertEqual(client["flow"], "")
        self.assertEqual(client["email"], "Anna")
        self.assertIn("@" + ENTRY_IP + ":", link)
        self.assertNotIn(EXIT_IP, link)
        outbound = config["outbounds"][-1]
        self.assertEqual(outbound["settings"]["vnext"][0]["address"], EXIT_IP)
        self.assertEqual(
            outbound["settings"]["vnext"][0]["users"][0]["flow"],
            "xtls-rprx-vision",
        )

    def test_add_keeps_existing_uuid_and_common_exit(self):
        state, _link = cascade.add_profile(sample_state(), "Anna")
        anna = state["profiles"]["anna"]["uuid"]
        exit_uuid = state["exits"]["exit"]["uuid"]
        updated, link = cascade.add_profile(state, "Boris")
        self.assertEqual(updated["profiles"]["anna"]["uuid"], anna)
        self.assertEqual(updated["exits"]["exit"]["uuid"], exit_uuid)
        self.assertEqual(updated["commonExit"], "exit")
        self.assertEqual(updated["profiles"]["boris"]["exit"], "exit")
        self.assertTrue(link.endswith("#Boris"))
        shown = cascade.show_link(updated, "boris")
        self.assertEqual(shown, link)

    def test_add_exit_keeps_old_objects(self):
        state, _link = cascade.add_profile(sample_state(), "Anna")
        info = sample_exit_info()
        info["address"] = "203.0.113.50"
        info["uuid"] = "22222222-2222-4222-8222-222222222222"
        updated = cascade.add_exit(state, "madrid", "Madrid", info)
        self.assertEqual(updated["profiles"]["anna"]["uuid"], state["profiles"]["anna"]["uuid"])
        self.assertEqual(updated["exits"]["exit"]["uuid"], state["exits"]["exit"]["uuid"])
        self.assertEqual(updated["commonExit"], "exit")
        config = cascade.render_entry_config(updated)
        self.assertEqual(config["routing"]["rules"][-1]["outboundTag"], "to-exit")
        user_rules = [rule for rule in config["routing"]["rules"] if "user" in rule]
        self.assertEqual(user_rules, [{"type": "field", "user": ["Madrid"], "outboundTag": "to-madrid"}])
        text = cascade.format_list(updated)
        self.assertNotIn("vless://", text)
        self.assertIn("Anna | exit | " + EXIT_IP, text)
        self.assertIn("Madrid | madrid | 203.0.113.50", text)

    def test_show_does_not_use_exit_address(self):
        state, _link = cascade.add_profile(sample_state(), "Anna")
        link = cascade.show_link(state, "ANNA")
        self.assertIn("@" + ENTRY_IP + ":", link)
        self.assertNotIn(EXIT_IP, link)
        self.assertTrue(link.endswith("#Anna"))

    def test_list_empty(self):
        text = cascade.format_list(sample_state())
        self.assertNotIn("vless://", text)
        self.assertIn("профилей нет", text)

    def test_exit_server_freedom_ipv4(self):
        config = cascade.render_exit_config(
            port=443, private_key=PRIV, short_id=SHORT, client_uuid=UID
        )
        self.assertEqual(
            config["outbounds"][0]["streamSettings"]["sockopt"]["domainStrategy"],
            "UseIPv4",
        )
        self.assertEqual(config["routing"]["rules"][-1]["network"], "tcp,udp")
        self.assertEqual(len([r for r in config["routing"]["rules"] if "network" in r]), 1)
        self.assertEqual(config["inbounds"][0]["listen"], "0.0.0.0")
        self.assertNotIn("AsIs", json.dumps(config))

    def test_port_80_rejected(self):
        with self.assertRaises(cascade.CascadeError):
            cascade.require_port(80)


class Tcp(unittest.TestCase):
    def test_open_and_closed(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        self.addCleanup(server.close)
        self.assertTrue(cascade.tcp_open("127.0.0.1", port, 0.5))
        self.assertFalse(cascade.tcp_open("127.0.0.1", 1, 0.3))


class Scripts(unittest.TestCase):
    def test_version_constant_and_no_grep_pipeline(self):
        py = (ROOT / "lib" / "cascade.py").read_text(encoding="utf-8")
        self.assertIn('XRAY_VERSION = "26.11.9"', py)
        for name in ("entry.sh", "exit.sh", "add-exit.sh", "keys.sh", "geo-update.sh", "lib/common.sh"):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertNotIn("| grep", text, name)
            self.assertNotIn("grep -", text, name)
            self.assertNotIn("ufw enable", text, name)
            self.assertNotIn("ufw --force enable", text, name)
            self.assertNotIn(" 80/tcp", text, name)
        bash = (ROOT / "lib" / "common.sh").read_text(encoding="utf-8")
        self.assertIn('XRAY_VERSION="26.11.9"', bash)
        entry = (ROOT / "entry.sh").read_text(encoding="utf-8")
        self.assertLess(entry.index("cascade_present"), entry.index("install_packages"))
        self.assertLess(entry.index("tcp-check"), entry.index("write-entry"))


class RealBinary(unittest.TestCase):
    def test_config_and_x25519_output(self):
        binary = Path("/tmp/xray-bin/xray")
        if not binary.exists():
            self.skipTest("нет локального xray 26.11.9")
        version = subprocess.check_output([str(binary), "version"], text=True)
        self.assertTrue(cascade.xray_version_matches(version, "26.11.9"))
        raw = subprocess.check_output([str(binary), "x25519"], text=True)
        private, public = cascade.parse_x25519(raw)
        self.assertNotIn("Hash32", public)
        state = cascade.new_entry_state(
            entry_ipv4=ENTRY_IP,
            port=2443,
            private_key=private,
            public_key=public,
            short_id=SHORT,
            exit_name="exit",
            exit_info=sample_exit_info(),
        )
        empty = cascade.render_entry_config(state)
        state, _link = cascade.add_profile(state, "Anna")
        entry = cascade.render_entry_config(state)
        exit_cfg = cascade.render_exit_config(
            port=2444, private_key=private, short_id=SHORT, client_uuid=UID
        )
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "entry.json").write_text(json.dumps(entry), encoding="utf-8")
            (folder / "empty.json").write_text(json.dumps(empty), encoding="utf-8")
            (folder / "exit.json").write_text(json.dumps(exit_cfg), encoding="utf-8")
            env = {"XRAY_LOCATION_ASSET": "/tmp/xray-bin"}
            for name in ("entry.json", "empty.json", "exit.json"):
                result = subprocess.run(
                    [str(binary), "run", "-test", "-c", str(folder / name)],
                    text=True,
                    capture_output=True,
                    env=env,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
