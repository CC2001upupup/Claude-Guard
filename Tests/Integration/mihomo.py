"""Routing and binding tests against an isolated Mihomo.

    python3 Tests/Integration/mihomo.py [path-to-mihomo]

Run from the repository root. Needs Python 3, Node.js 18 or later, the Swift
toolchain, and a Mihomo binary (default: the one inside Clash Verge). Starts a
throwaway core in a temporary directory with synthetic nodes, loopback
receivers and its own control socket. TUN and DNS are off. Never touches the
user's controller, configuration or processes.
"""
from copy import deepcopy
import json
import re
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

CORE = sys.argv[1] if len(sys.argv) > 1 else "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"
GROUP = "CLAUDE_PROXY_OR_BLOCK"
LOCAL = "127.0.0.1"
SCRIPT = Path("Claude-Clash/clash-verge.js").read_text()


def passed(label):
    print("PASS", label, flush=True)


class Receiver:
    """Counts the TCP connections that reach one exit and keeps them open."""

    def __init__(self, name):
        self.name, self.count, self.held = name, 0, []
        self.sock = socket.socket()
        self.sock.bind((LOCAL, 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                self.held.append(self.sock.accept()[0])
            except OSError:
                return
            self.count += 1

    def release(self):
        while self.held:
            self.held.pop().close()


def free_port():
    with socket.socket() as sock:
        sock.bind((LOCAL, 0))
        return sock.getsockname()[1]


class Guard:
    """Asks one long-lived Swift test process for snapshots."""

    def __init__(self, work, control, port):
        self.work, self.step = work, 0
        env = dict(os.environ, TEST_MIHOMO_SOCKET=control, TEST_MIHOMO_PORT=str(port), TEST_MIHOMO_DIRECTORY=str(work))
        self.process = subprocess.Popen(["swift", "test", "--skip-build", "--filter", "MihomoTests.serveSnapshots"],
                                        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def send(self, options):
        partial = self.work / "request.tmp"
        partial.write_text(json.dumps(options))
        partial.rename(self.work / f"request-{self.step}.json")

    def ask(self, **options):
        self.send(options)
        reply = self.work / f"reply-{self.step}.json"
        deadline = time.monotonic() + 60
        while not reply.exists():
            assert self.process.poll() is None, self.process.stdout.read()
            assert time.monotonic() < deadline, "No reply from the Swift test"
            time.sleep(0.01)
        self.step += 1
        return json.loads(reply.read_text())

    def stop(self):
        self.send({"stop": True})
        output = self.process.communicate(timeout=30)[0]
        # Swift Testing prints "1 test passed" or, in newer toolchains, "1 test in 1 suite passed".
        assert self.process.returncode == 0 and re.search(r"\b1 test (?:in \d+ suites? )?passed", output), output


def run(work, primary, backup, direct_sink):
    control = str(work / "mihomo.sock")
    config = work / "config.yaml"
    port, mixed = free_port(), free_port()
    receivers = [primary, backup, direct_sink]

    def profile(names):
        base = {"ipv6": True, "mixed-port": mixed, "hosts": {"localhost": LOCAL},
                "external-controller-unix": control, "allow-lan": False, "tun": {"enable": False},
                "profile": {"store-selected": True}, "rules": ["MATCH,DIRECT"], "proxies": [
                    {"name": node.name, "type": "vless", "server": LOCAL, "port": node.port,
                     "uuid": "4f2a5010-8f8a-4e29-8dc1-f9644eff138d", "udp": True}
                    for node in (primary, backup) if node.name in names]}
        script = SCRIPT + '\nCLAUDE_DOMAINS.push("localhost"); CLAUDE_NODE_NAMES=["primary","backup"]; CLAUDE_PORT=' + str(port)
        script += '; console.log(JSON.stringify(main(' + json.dumps(base) + ')));'
        result = json.loads(subprocess.check_output(["node", "-e", script]))
        config.write_text(json.dumps(result))
        subprocess.run([CORE, "-d", str(work), "-f", str(config), "-t"], stdout=subprocess.DEVNULL, check=True)
        result["dns"] = {"enable": False}
        return result

    normal, only_backup, empty = profile(["primary", "backup"]), profile(["backup"]), profile([])
    assert normal["listeners"][0]["proxy"] == GROUP
    config.write_text(json.dumps(normal))

    def api(path, body=None, method="PUT"):
        args = ["curl", "--disable", "--silent", "--show-error", "--fail", "--noproxy", "*", "--unix-socket", control,
                "--max-time", "3", "http://localhost/" + path]
        if body is not None:
            args.extend(["-X", method, "--data", json.dumps(body)])
        return json.loads(subprocess.check_output(args) or "null")

    def reload(data):
        config.write_text(json.dumps(data))
        api("configs?force=true", {"path": str(config)})
        time.sleep(0.3)

    def choose(name, group=GROUP):
        api("proxies/" + group, {"name": name})
        assert api("proxies/" + group)["now"] == name

    def variant(**changes):
        data = deepcopy(normal)
        data.update(changes)
        return data

    def with_listener(**changes):
        data = deepcopy(normal)
        for key, value in changes.items():
            if value is None:
                data["listeners"][0].pop(key, None)
            else:
                data["listeners"][0][key] = value
        return data

    guard = Guard(work, control, port)

    def check(label, decision, binding, direct=False, **options):
        reply = guard.ask(**options)
        actual = (reply["decision"], reply["port"]["binding"], reply["immediate"])
        assert actual == (decision, binding, direct), (label, reply)
        if decision in ("protected", "protected-offline"):
            assert reply["pinnedCheck"] == "ok" and not reply["warning"] and reply["port"]["lastObservedAt"], reply
        else:
            assert reply["pinnedCheck"] != "ok", reply
        assert reply["system"]["guarantee"] == "monitored-only-no-preblock"
        passed(f"{label}: {decision}, {binding}, immediate={direct}")
        return reply

    def request(protocol, through=port):
        """Opens a tunnel to the direct sink's address and sends a few bytes."""
        client = socket.create_connection((LOCAL, through), 1)
        client.settimeout(2)
        if protocol == "CONNECT":
            address = f"{LOCAL}:{direct_sink.port}"
            client.sendall(f"CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n".encode())
            assert b"200" in client.recv(256)
        else:
            client.sendall(b"\x05\x01\x00")
            assert client.recv(2) == b"\x05\x00"
            client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(LOCAL) + struct.pack("!H", direct_sink.port))
            assert client.recv(32)[:2] == b"\x05\x00"
        client.sendall(b"test")
        return client

    def finish(client):
        """Closes both ends: Mihomo lists a tunnel until the far side closes too."""
        client.close()
        for receiver in receivers:
            receiver.release()
        deadline = time.monotonic() + 2
        while api("connections")["connections"] and time.monotonic() < deadline:
            time.sleep(0.02)

    def reached(protocol, through=port):
        """Returns how many connections each receiver got for one request."""
        before = [r.count for r in receivers]
        client = request(protocol, through)
        deadline = time.monotonic() + 2
        while [r.count for r in receivers] == before and time.monotonic() < deadline:
            time.sleep(0.01)
        time.sleep(0.25)  # leave time for a second, unwanted connection
        finish(client)
        return {r.name: r.count - old for r, old in zip(receivers, before)}

    def only(name):
        return {r.name: int(r.name == name) for r in receivers}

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
            assert channel.recv(32)[:2] == b"\x05\x00"
            packet = b"\x00\x00\x00\x03\x09localhost" + struct.pack("!H", destination.getsockname()[1]) + b"probe"
            client.sendto(packet, (LOCAL, mixed))
            if not select.select([destination], [], [], 0.5)[0]:
                return False
            return destination.recv(64) == b"probe"

    core = subprocess.Popen([CORE, "-d", str(work), "-f", str(config)], stdout=subprocess.DEVNULL)
    try:
        for _ in range(250):
            if Path(control).exists():
                break
            time.sleep(0.02)
        time.sleep(0.3)

        # T1: whatever happens to the mode or the rules, port 17897 reaches the
        # selected node only. The general port shows that each change took effect.
        assert api("proxies/" + GROUP)["now"] == "REJECT"
        choose("primary")
        lost = variant(rules=["MATCH,DIRECT"])
        cases = [("rule mode", normal, None, "direct_sink"), ("direct mode", variant(mode="direct"), None, "direct_sink"),
                 ("global mode, GLOBAL=DIRECT", variant(mode="global"), "DIRECT", "direct_sink"),
                 ("global mode, GLOBAL=backup", variant(mode="global"), "backup", "backup"),
                 ("rules reduced to MATCH,DIRECT", lost, None, "direct_sink")]
        for label, data, target, general in cases:
            reload(data)
            if target:
                choose(target, "GLOBAL")
            assert api("proxies/" + GROUP)["now"] == "primary"
            for protocol in ("CONNECT", "SOCKS5"):
                got = reached(protocol)
                assert got == only("primary"), (label, protocol, got)
                control_run = reached(protocol, mixed)
                assert control_run == only(general), (label, protocol, "general port", control_run)
            passed(f"T1 {label}: 17897 -> primary 2/2, backup 0, direct 0 (general port -> {general})")
        # The counters do see a leak when there is one.
        reload(with_listener(proxy="DIRECT"))
        assert reached("CONNECT") == only("direct_sink")
        passed("T1 control: a listener bound to DIRECT is counted at direct_sink")

        # Cold start: nothing is claimed before a client connects.
        reload(normal)
        choose("REJECT")
        check("REJECT before any evidence", "configured-awaiting-connection", "awaiting-connection", fresh=True)
        choose("primary")
        check("no connection yet", "configured-awaiting-connection", "awaiting-connection", fresh=True)
        before = [r.count for r in receivers]
        for _ in range(3):
            guard.ask()
        assert [r.count for r in receivers] == before
        passed("Guard's checks open no connection of their own")
        client = request("CONNECT")
        check("first client connection", "protected", "verified-by-connection")
        check("a one-shot status sees it too", "protected", "verified-by-connection", fresh=True)
        finish(client)
        check("client closed, nothing changed", "protected", "verified-by-connection")
        choose("REJECT")
        offline = check("REJECT after evidence", "protected-offline", "verified-by-connection")
        assert "热重载" in offline["port"]["note"]
        choose("backup")
        check("switched node", "configured-awaiting-connection", "awaiting-connection")
        client = request("SOCKS5")
        check("backup after a manual switch", "protected", "verified-by-connection")
        finish(client)
        choose("primary")

        # T2: reaching the group by coincidence is not a binding.
        to_group = normal["rules"][:-1] + ["MATCH," + GROUP]
        ordinary = with_listener(proxy=None)
        ordinary["rules"] = to_group
        sub_rule = with_listener(proxy=None, rule="coincidence")
        sub_rule["sub-rules"] = {"coincidence": ["MATCH," + GROUP]}
        sub_rule["rules"] = to_group
        for label, data in [("ordinary rule", ordinary), ("sub-rule", sub_rule)]:
            reload(data)
            client = request("CONNECT")
            check("T2 coincidence, " + label, "pinned-listener-binding-invalid", "mismatch", fresh=True)
            finish(client)
        in_global = with_listener(proxy=None)
        in_global["mode"] = "global"
        reload(in_global)
        choose(GROUP, "GLOBAL")
        client = request("CONNECT")
        check("T2 coincidence, GLOBAL", "pinned-rules-invalid", "unavailable", True, fresh=True)
        # Even if the mode returns to rule while that connection lives on.
        api("configs", {"mode": "rule"}, "PATCH")
        check("T2 GLOBAL's connection after returning to rule mode", "pinned-listener-binding-invalid", "mismatch", fresh=True)
        finish(client)

        # T2: the same process rebinds the listener. Rules, groups and /configs
        # stay equal, so only the next connection can show it.
        for target, binding, direct in [("DIRECT", "direct", True), ("backup", "mismatch", False)]:
            reload(normal)
            choose("primary")
            client = request("CONNECT")
            check("bound again", "protected", "verified-by-connection", fresh=True)
            finish(client)
            pid = core.pid
            reload(with_listener(proxy=target))
            unseen = guard.ask()
            print(f"INFO before any connection, rebinding to {target} reads as {unseen['port']['binding']}", flush=True)
            client = request("CONNECT")
            check(f"T2 same PID, listener rebound to {target}", "pinned-listener-binding-invalid", binding, direct)
            finish(client)
            check(f"T2 finding held after that connection closed ({target})", "pinned-listener-binding-invalid", binding, direct)
            assert core.pid == pid and core.poll() is None

        for mode, expected in [("global", "pinned-rules-invalid"), ("direct", "direct-mode")]:
            reload(variant(mode=mode))
            check(mode + " mode", expected, "unavailable", True, fresh=True)

        outdated = with_listener(proxy=None)
        outdated["rules"] = ["AND,((IN-NAME,claude-pinned-local),(IP-CIDR,127.0.0.1/32,no-resolve)),REJECT-DROP",
                             "IN-NAME,claude-pinned-local," + GROUP, "IN-NAME,claude-pinned-local,REJECT"] + normal["rules"]
        reload(outdated)
        reply = check("previous Clash script", "pinned-listener-binding-invalid", "mismatch", fresh=True)
        assert reply["detail"] == "listener:outdated-clash-script"

        # Rules for Desktop and browsers.
        reload(normal)
        choose("primary")
        assert not udp_delivered(), "The healthy template allowed UDP through"
        blocked = deepcopy(normal)
        blocked["rules"].remove("AND,((NETWORK,udp),(DOMAIN-SUFFIX,localhost)),REJECT")
        reload(blocked)
        assert udp_delivered(), "Broken UDP template did not reach the local control receiver"
        passed("live UDP block and direct control with a loopback receiver")
        unsafe = deepcopy(normal)
        unsafe["rules"].remove("AND,((NETWORK,udp),(DOMAIN-SUFFIX,claude.ai)),REJECT")
        reload(unsafe)
        check("UDP fallback", "pinned-rules-invalid", "awaiting-connection", True, fresh=True)
        for rule in ["PROCESS-NAME,Google Chrome Helper,DIRECT", "DOMAIN-KEYWORD,statsig,DIRECT", "DST-PORT,80,DIRECT",
                     "DST-PORT,8000-9000,DIRECT"]:
            unsafe = deepcopy(normal)
            unsafe["rules"].insert(0, rule)
            reload(unsafe)
            check(rule, "pinned-rules-invalid", "awaiting-connection", True, fresh=True)
            if rule.startswith("PROCESS-NAME"):
                check("browser-only conflict leaves Desktop and CLI running", "configured-awaiting-connection",
                      "awaiting-connection", fresh=True, daemon=True)

        reload(normal)
        choose("primary")
        reload(only_backup)
        assert api("proxies/" + GROUP)["now"] == "REJECT"
        before = [r.count for r in receivers]
        check("selected primary removed, backup remains", "configured-awaiting-connection", "awaiting-connection", fresh=True)
        try:
            request("CONNECT").close()
        except (OSError, AssertionError):
            pass
        time.sleep(0.3)
        assert [r.count for r in receivers] == before
        passed("REJECT reached no receiver")
        reload(empty)
        check("all nodes removed", "configured-awaiting-connection", "awaiting-connection", fresh=True)
        missing = deepcopy(empty)
        missing.update({"listeners": [], "proxy-groups": [], "rules": ["MATCH,DIRECT"]})
        reload(missing)
        check("missing listener + missing selector + DIRECT", "pinned-rules-invalid", "unavailable", True, fresh=True)
        reload(normal)
        choose("primary")
        client = request("CONNECT")
        check("restored", "protected", "verified-by-connection")
        finish(client)
        guard.stop()
    finally:
        if guard.process.poll() is None:
            guard.process.terminate()
        core.terminate()
        core.wait(timeout=5)


if __name__ == "__main__":
    subprocess.run(["swift", "build", "--build-tests"], check=True)
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        run(Path(tmp), Receiver("primary"), Receiver("backup"), Receiver("direct_sink"))
