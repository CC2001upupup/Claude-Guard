"""Run from the repo root with python3 Tests/Integration/mihomo.py [path-to-mihomo].
Uses a throwaway core, synthetic nodes, and loopback only. Never touches the user's controller."""
from copy import deepcopy
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time

CORE = sys.argv[1] if len(sys.argv) > 1 else "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"
GROUP = "CLAUDE_PROXY_OR_BLOCK"
LOCAL = "127.0.0.1"
SCRIPT = Path("Claude-Clash/clash-verge.js").read_text()


def listener():
    sock = socket.socket()
    sock.bind((LOCAL, 0))
    sock.listen()
    return sock


def run(work, node, sink):
    control = str(work / "mihomo.sock")
    config = work / "config.yaml"
    with listener() as reserved, listener() as general:
        port = reserved.getsockname()[1]
        mixed = general.getsockname()[1]

    def profile(names):
        base = {"ipv6": True, "mixed-port": mixed, "hosts": {"localhost": LOCAL},
                "external-controller-unix": control, "allow-lan": False, "tun": {"enable": False},
                "profile": {"store-selected": True}, "rules": ["MATCH,DIRECT"], "proxies": [
                    {"name": name, "type": "vless", "server": LOCAL, "port": node.getsockname()[1],
                     "uuid": "4f2a5010-8f8a-4e29-8dc1-f9644eff138d", "udp": True} for name in names]}
        script = SCRIPT + '\nCLAUDE_DOMAINS.push("localhost"); CLAUDE_NODE_NAMES=["primary","backup"]; CLAUDE_PORT=' + str(port)
        script += '; console.log(JSON.stringify(main(' + json.dumps(base) + ')));'
        result = json.loads(subprocess.check_output(["node", "-e", script]))
        config.write_text(json.dumps(result))
        subprocess.run([CORE, "-d", str(work), "-f", str(config), "-t"], stdout=subprocess.DEVNULL, check=True)
        result["dns"] = {"enable": False}
        return result

    normal, backup, empty = profile(["primary", "backup"]), profile(["backup"]), profile([])
    config.write_text(json.dumps(normal))

    def api(path, body=None):
        args = ["curl", "--disable", "--silent", "--fail", "--noproxy", "*", "--unix-socket", control,
                "--max-time", "3", "http://localhost/" + path]
        if body is not None:
            args.extend(["-X", "PUT", "--data", json.dumps(body)])
        return json.loads(subprocess.check_output(args) or "null")

    def reload(data):
        config.write_text(json.dumps(data))
        api("configs?force=true", {"path": str(config)})
        time.sleep(0.15)

    def choose(name):
        api("proxies/" + GROUP, {"name": name})
        assert api("proxies/" + GROUP)["now"] == name

    def check(label, expected, direct=False, daemon=False):
        env = dict(os.environ, TEST_MIHOMO_SOCKET=control, TEST_MIHOMO_PORT=str(port),
                   TEST_MIHOMO_DAEMON=str(int(daemon)), TEST_MIHOMO_DECISION=expected, TEST_MIHOMO_DIRECT=str(int(direct)))
        result = subprocess.run(["swift", "test", "--skip-build", "--filter", "MihomoTests.liveSnapshot"],
                                env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if result.returncode or "1 test passed" not in result.stdout:
            raise AssertionError(label + "\n" + result.stdout)
        print("PASS", label, expected, "immediate=" + str(direct), flush=True)

    # Use IPv6 localhost to exercise the non-probe path with a loopback destination.
    def connect(expected):
        with socket.create_connection((LOCAL, port), 1) as client:
            dest = "[::1]:" + str(sink.getsockname()[1])
            client.sendall(("CONNECT " + dest + " HTTP/1.1\r\nHost: " + dest + "\r\n\r\n").encode())
            assert b"200" in client.recv(256)
            client.sendall(b"test")
            ready = select.select([node, sink], [], [], 2)[0]
            assert ready == [expected], ready
            expected.accept()[0].close()

    # Exercise the UDP fallback with a synthetic protected suffix, a local hosts
    # entry, and a real SOCKS5 datagram. Never resolve a public name.
    def udp_delivered():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as destination, \
             socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client, \
             socket.create_connection((LOCAL, mixed), 1) as channel:
            destination.bind((LOCAL, 0))
            channel.sendall(b"\x05\x01\x00")
            assert channel.recv(2) == b"\x05\x00"
            channel.sendall(b"\x05\x03\x00\x01" + b"\0" * 6)
            reply = channel.recv(32)
            assert reply[:2] == b"\x05\x00"
            packet = b"\x00\x00\x00\x03\x09localhost" + struct.pack("!H", destination.getsockname()[1]) + b"probe"
            client.sendto(packet, (LOCAL, mixed))
            if not select.select([destination], [], [], 0.5)[0]:
                return False
            return destination.recv(64) == b"probe"

    core = subprocess.Popen([CORE, "-d", str(work), "-f", str(config)], stdout=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if Path(control).exists():
                break
            time.sleep(0.02)
        time.sleep(0.15)
        assert api("proxies/" + GROUP)["now"] == "REJECT"
        check("no saved selection", "protected-offline")
        choose("primary")
        check("normal", "protected")
        connect(node)
        assert not udp_delivered(), "The healthy template allowed UDP through"
        blocked = deepcopy(normal)
        blocked["rules"].remove("AND,((NETWORK,udp),(DOMAIN-SUFFIX,localhost)),REJECT")
        reload(blocked)
        assert udp_delivered(), "Broken UDP template did not reach the local control receiver"
        print("PASS live UDP block and direct control with a loopback receiver", flush=True)

        wrong = deepcopy(normal)
        wrong["listeners"][0]["proxy"] = "DIRECT"
        reload(wrong)
        connect(sink)
        check("same PID, listener forced direct", "pinned-listener-binding-invalid", True)

        for mode, expected in [("global", "pinned-rules-invalid"), ("direct", "direct-mode")]:
            changed = deepcopy(normal)
            changed["mode"] = mode
            reload(changed)
            check(mode + " mode", expected, True)

        legacy = deepcopy(normal)
        legacy["listeners"][0]["proxy"] = GROUP
        legacy["rules"] = legacy["rules"][3:]
        reload(legacy)
        check("old listener without verifiable binding", "pinned-listener-binding-invalid")

        unsafe = deepcopy(normal)
        unsafe["rules"].remove("AND,((NETWORK,udp),(DOMAIN-SUFFIX,claude.ai)),REJECT")
        reload(unsafe)
        check("UDP fallback", "pinned-rules-invalid", True)

        for rule in ["PROCESS-NAME,Google Chrome Helper,DIRECT", "DOMAIN-KEYWORD,statsig,DIRECT"]:
            unsafe = deepcopy(normal)
            unsafe["rules"].insert(0, rule)
            reload(unsafe)
            check(rule, "pinned-rules-invalid", True)
            if rule.startswith("PROCESS-NAME"):
                check("browser-only conflict leaves Desktop and CLI running", "protected", daemon=True)

        reload(normal)
        choose("primary")
        reload(backup)
        assert api("proxies/" + GROUP)["now"] == "REJECT"
        check("selected primary removed, backup remains", "protected-offline")
        choose("backup")
        check("manual backup", "protected")
        reload(empty)
        check("all nodes removed", "protected-offline")

        missing = deepcopy(empty)
        missing.update({"listeners": [], "proxy-groups": [], "rules": ["MATCH,DIRECT"]})
        reload(missing)
        check("missing listener + missing selector + DIRECT", "pinned-rules-invalid", True)
        reload(normal)
        choose("primary")
        check("restored", "protected")
    finally:
        core.terminate()
        core.wait(timeout=5)


if __name__ == "__main__":
    subprocess.run(["swift", "build", "--build-tests"], check=True)
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp, listener() as node, socket.socket(socket.AF_INET6) as sink:
        sink.bind(("::1", 0))
        sink.listen()
        run(Path(tmp), node, sink)
