import Foundation
import Testing
@testable import GuardCore

@Suite struct PinnedProxyTests {
    var pin = PinnedProxy(port: 17897, group: "Pinned", allowedNodes: ["main", "spare"])
    var proxies: [String: [String: Any]] = [
        "Pinned": ["type": "Selector", "all": ["REJECT", "main", "spare"], "now": "main"],
        "main": ["type": "Vless"], "spare": ["type": "Vless"], "REJECT": ["type": "Reject"], "DIRECT": ["type": "Direct"]
    ]

    @Test(arguments: ["REJECT", "main", "spare"]) mutating func allowedSelections(name: String) {
        proxies["Pinned"]?["now"] = name
        #expect(verifiedSelection(pin, proxies: proxies) == name)
    }

    @Test mutating func unsafeGroups() {
        proxies["Pinned"]?["now"] = "DIRECT"
        #expect(verifiedSelection(pin, proxies: proxies) == nil && leadsToDirect("Pinned", proxies: proxies))
        proxies["Pinned"]?["now"] = "main"
        proxies["spare"]?["type"] = "Direct"
        #expect(verifiedSelection(pin, proxies: proxies) == nil && !leadsToDirect("Pinned", proxies: proxies))
        proxies["spare"]?["type"] = "Vless"
        proxies["Pinned"]?["all"] = ["main", "OTHER", "REJECT"]
        #expect(verifiedSelection(pin, proxies: proxies) == nil)
        proxies["Pinned"]?["all"] = ["main", "spare"]
        #expect(verifiedSelection(pin, proxies: proxies) == nil, "A manual group needs REJECT")
    }

    @Test mutating func dialerProxyIsOptIn() {
        proxies["main"]?["dialer-proxy"] = "PROXY"
        #expect(verifiedSelection(pin, proxies: proxies) == nil)
        pin.allowDialerProxy = true
        #expect(verifiedSelection(pin, proxies: proxies) == "main")
    }

    @Test(arguments: ["URLTest", "Fallback"]) mutating func automaticGroups(type: String) {
        proxies["Pinned"] = ["type": type, "all": ["main", "spare"], "now": "spare"]
        #expect(verifiedSelection(pin, proxies: proxies) == nil)
        pin.allowedGroupTypes = [.selector, .urlTest, .fallback]
        #expect(verifiedSelection(pin, proxies: proxies) == "spare")
        proxies["Pinned"]?["all"] = ["main", "spare", "DIRECT"]
        #expect(verifiedSelection(pin, proxies: proxies) == nil)
    }

    @Test func listenerOwnership() {
        let listing = "tcp4 0 0 127.0.0.1.17897 *.* LISTEN 0 0 131072 131072 123 0"
        #expect(ownsListener(listing, port: 17897, corePID: 123))
        #expect(!ownsListener(listing, port: 7897, corePID: 123))
        #expect(!ownsListener(listing, port: 17897, corePID: 999))
        #expect(!ownsListener(listing.replacingOccurrences(of: "127.0.0.1", with: "*"), port: 17897, corePID: 123))
    }

    @Test func listenerOwnershipFollowsTheHeader() {
        let classic = """
        Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)      rhiwat  shiwat    pid   epid state  options
        tcp4       0      0  127.0.0.1.17897        *.*                    LISTEN       131072  131072    123      0 0x0100 0x00000006
        """
        #expect(ownsListener(classic, port: 17897, corePID: 123))
        #expect(!ownsListener(classic, port: 17897, corePID: 131072))
        let named = """
        Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)      rxbytes      txbytes  rhiwat  shiwat    process:pid   state  options
        tcp4       0      0  127.0.0.1.17897        *.*                    LISTEN             0            0  131072  131072    mihomo:123  0 0x0100
        """
        #expect(ownsListener(named, port: 17897, corePID: 123))
        #expect(!ownsListener(named, port: 17897, corePID: 0))
        #expect(!ownsListener(named.replacingOccurrences(of: "127.0.0.1", with: "*"), port: 17897, corePID: 123))
    }

    @Test func listenerTableIsReadOnlyWhenNeeded() throws {
        let core = try #require(CoreIdentity(pid: getpid())), other = try #require(CoreIdentity(pid: getppid()))
        var reads = 0
        var owner = core.pid
        let cache = ListenerCache { _, pid in reads += 1; return pid == owner }
        func owns(_ identity: CoreIdentity, _ now: Double, port: Int = 17897, force: Bool = false) -> Bool? {
            cache.owns(port: port, core: identity, now: now, interval: 10, force: force)
        }
        for time in 0..<10 { #expect(owns(core, Double(time)) == true) }
        #expect(reads == 1)
        #expect(owns(core, 10) == true && reads == 2)
        #expect(owns(core, 11, force: true) == true && reads == 3)
        #expect(owns(other, 12) == false && reads == 4, "A new core must be checked at once")
        owner = other.pid
        #expect(owns(core, 13) == false && reads == 5, "A failed check is never cached")
        #expect(owns(core, 14) == false && reads == 6)
    }
}

@Suite struct TrafficTests {
    private func row(_ host: String, _ process: String, id: String = "1") -> [String: Any] {
        ["id": id, "download": 10, "chains": ["node"], "metadata": ["host": host, "processPath": process]]
    }
    private func parse(_ rows: [[String: Any]]) -> ConnectionSample {
        parseConnections(rows, domains: defaultProtectedDomains, claudePatterns: claudePathPatterns(TargetSettings()),
                         browserPatterns: TargetSettings().browsers.pathPatterns)
    }

    @Test func attribution() {
        let chrome = "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
        let sample = parse([
            row("claude.ai", "/Applications/Claude.app/Contents/MacOS/Claude"),
            row("api.anthropic.com", NSHomeDirectory() + "/.local/share/claude/versions/2.1.0"),
            row("x.claudemcpclient.com", chrome), row("example.com", "/Applications/Safari.app/Contents/MacOS/Safari"),
            row("claude.ai", "/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking")
        ])
        #expect(sample.claude?.entries.count == 2)
        #expect(sample.browsers == ["Google Chrome", "Safari"])
        #expect(parse([row("claude.ai", "")]).claude == nil, "Unknown processes cannot prove that Claude is idle")
        #expect(parse([]).claude?.entries.isEmpty == true)
    }

    @Test func freshBytesOnly() {
        var traffic = ClaudeTrafficTracker()
        func sample(_ bytes: Int64) -> ClaudeConnections { ClaudeConnections(entries: [ClaudeConnection(id: "one", download: bytes, chains: ["Node"])]) }
        traffic.observe(sample(100), now: 0)
        traffic.observe(sample(100), now: 1)
        #expect(!traffic.receivedRecently(now: 1, grace: 30))
        traffic.observe(sample(101), now: 2)
        #expect(traffic.receivedRecently(now: 3, grace: 30) && !traffic.receivedRecently(now: 33, grace: 30))
        traffic.observe(nil, now: 34)
        #expect(!traffic.isFresh(now: 34))
    }

    @Test func connectivityNeedsCountAndDuration() {
        var tracker = ConnectivityTracker(failureThreshold: 3, minimumFailureSeconds: 30)
        tracker.record(.reachable, now: 0)
        for time in [1.0, 2, 3] { tracker.record(.confirmedFailure, now: time) }
        #expect(!tracker.decision.shouldTerminate)
        tracker.record(.confirmedFailure, now: 31)
        #expect(tracker.decision == .nodeUnavailable)
        tracker.record(.inconclusive, now: 32)
        #expect(!tracker.decision.shouldTerminate && tracker.failures == 0)
        tracker.record(.reachable, now: 61)
        #expect(tracker.decision == .healthy)
    }

    @Test func probesAndNodeTests() {
        #expect(nodeTestVerdict(ControllerReply(status: 200, json: ["delay": 50])) == .reachable)
        #expect(nodeTestVerdict(ControllerReply(status: 504, json: ["message": "Timeout"])) == .unreachable)
        #expect(nodeTestVerdict(ControllerReply(status: 404, json: ["message": "Not Found"])) == .unknown)
        #expect(nodeTestVerdict(ControllerReply(status: 503, json: nil)) == .unknown)
        #expect(nodeTestVerdict(nil) == .unknown)
        #expect(ProbeOutcome(host: "t", exitCode: 0, httpStatus: 403).reachable)
        #expect(!ProbeOutcome(host: "t", exitCode: 60, httpStatus: 200).reachable)
        #expect(proxyEndpoint(["mixed-port": 7897, "socks-port": 7898])?.url == "http://127.0.0.1:7897")
        #expect(proxyEndpoint(["mixed-port": 0, "socks-port": 7898])?.url == "socks5h://127.0.0.1:7898")
        #expect(coreJSON(socketPath: "/tmp/claude-guard-does-not-exist.sock", path: "/configs") == nil)
    }
}
