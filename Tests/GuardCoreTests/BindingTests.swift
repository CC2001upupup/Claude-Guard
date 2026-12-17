import Darwin
import Foundation
import Testing
@testable import GuardCore

/// Evidence for the dedicated listener comes only from connections that clients make.
@Suite struct BindingTests {
    let pin = PinnedProxy(port: 17897, group: group, allowedNodes: ["main", "spare"])
    let core = CoreIdentity(pid: getpid())!
    let start = Date(timeIntervalSince1970: 1_800_000_000)
    var tracker = BindingTracker()

    private func config(_ revision: Int = 0, type: String = "Selector") -> ConfigurationFingerprint {
        ConfigurationFingerprint(mode: "rule", config: ["mixed-port": 7897], groupType: type,
                                 members: ["REJECT", "main", "spare"], rulesRevision: revision)
    }
    /// `at` is when the client connected, in seconds after `start`.
    private func row(_ leaf: String = "main", at: Double, _ changes: [String: String] = [:], rule: String = "",
                     chains: [String]? = nil) throws -> PinnedConnection {
        let formatter = ISO8601DateFormatter()
        var metadata = ["inboundIP": "127.0.0.1", "inboundPort": "17897", "inboundName": pinnedInboundName,
                        "specialProxy": group, "specialRules": ""]
        metadata.merge(changes) { _, new in new }
        return try #require(PinnedConnection(row: ["start": formatter.string(from: start.addingTimeInterval(at)), "rule": rule,
                                                   "chains": chains ?? [leaf, group], "metadata": metadata], port: 17897))
    }
    private mutating func observe(_ rows: [PinnedConnection], at: Double, selection: String = "main", offline: Bool = false,
                                  _ fingerprint: ConfigurationFingerprint? = nil) -> ListenerCheck {
        tracker.observe(pin: pin, core: core, fingerprint: fingerprint ?? config(), selection: selection, offline: offline,
                        connections: rows, holdSeconds: 30, now: start.addingTimeInterval(at)).check
    }

    @Test mutating func waitsForTheFirstConnection() throws {
        for time in [0.0, 60, 86400] { #expect(observe([], at: time) == .awaiting) }
        #expect(observe([try row(at: 86401)], at: 86402) == .verified)
        #expect(observe([], at: 90000) == .verified, "Evidence is kept while nothing changes")
        #expect(tracker.evidence?.observedAt == start.addingTimeInterval(86402))
    }

    @Test mutating func coincidentalRoutesAreNotABinding() throws {
        let cases = [try row(at: 1, ["specialProxy": ""], rule: "Match"),
                     try row(at: 1, ["specialProxy": ""], rule: "InName"),
                     try row(at: 1, ["specialProxy": "", "specialRules": "sub"], rule: "Match"),
                     try row(at: 1, ["specialProxy": ""], chains: ["main", group, "GLOBAL"]),
                     try row(at: 1, ["inboundName": "ordinary"]), try row(at: 1, ["inboundIP": "::1"]),
                     try row(at: 1, ["specialProxy": "spare"], chains: ["spare"])]
        for item in cases {
            tracker = BindingTracker()
            #expect(observe([item], at: 2) == .mismatch)
        }
        #expect(PinnedConnection(row: ["chains": ["DIRECT"], "metadata": ["inboundPort": "7897"]], port: 17897) == nil)
    }

    @Test mutating func directConnectionsAreAlwaysAHazard() throws {
        #expect(observe([try row(at: 1)], at: 2) == .verified)
        #expect(observe([try row(at: 3), try row(at: 3, ["specialProxy": "DIRECT"], chains: ["DIRECT"])], at: 4) == .direct)
        #expect(observe([], at: 5) == .direct, "A short connection must not escape notice between polls")
        #expect(observe([try row(at: 6)], at: 7) == .verified, "A later good connection shows the repair")
        #expect(observe([try row(at: 3, chains: ["DIRECT", group])], at: 8) == .direct)
        #expect(observe([], at: 39) == .awaiting, "The finding ends, but earlier evidence stays invalid")
    }

    @Test mutating func anotherAllowedNodeIsStillTheWrongExit() throws {
        #expect(observe([], at: 0) == .awaiting)
        #expect(observe([try row("spare", at: 1)], at: 2) == .mismatch)
        tracker = BindingTracker()
        #expect(observe([try row("stranger", at: -10)], at: 2) == .mismatch, "A node outside the list is wrong at any age")
    }

    @Test mutating func switchingNodesNeedsNewEvidence() throws {
        let old = try row(at: 1)
        #expect(observe([old], at: 2) == .verified)
        #expect(observe([old], at: 3, selection: "spare") == .awaiting, "The old node's connection may still be open")
        #expect(observe([old, try row("spare", at: 4)], at: 5, selection: "spare") == .verified)
        #expect(observe([try row("main", at: 6)], at: 7, selection: "spare") == .mismatch)
    }

    @Test mutating func rejectAndOfflineKeepOnlyExistingEvidence() throws {
        #expect(observe([], at: 0, selection: "REJECT", offline: true) == .awaiting)
        #expect(observe([], at: 1, selection: "main", offline: true) == .awaiting)
        #expect(observe([try row(at: 2)], at: 3) == .verified)
        #expect(observe([], at: 4, offline: true) == .verified)
        #expect(observe([], at: 5, selection: "REJECT", offline: true) == .verified)
        #expect(observe([], at: 6) == .awaiting, "Leaving REJECT needs a new connection")
    }

    @Test mutating func reloadOrModeChangeDiscardsEvidence() throws {
        let old = try row(at: 1)
        #expect(observe([old], at: 2) == .verified)
        #expect(observe([old], at: 3, config(1)) == .awaiting)
        #expect(observe([old], at: 4, config(1)) == .awaiting, "A survivor proves nothing about the new configuration")
        #expect(observe([old, try row(at: 5)], at: 6, config(1)) == .verified)
        tracker.forgetConfiguration()
        #expect(observe([], at: 7, config(1)) == .awaiting)
    }

    @Test mutating func anotherCoreStartsOver() throws {
        #expect(observe([try row(at: 1)], at: 2) == .verified)
        let other = try #require(CoreIdentity(pid: getppid()))
        #expect(tracker.observe(pin: pin, core: other, fingerprint: config(), selection: "main", offline: false, connections: [],
                                holdSeconds: 30, now: start.addingTimeInterval(3)).check == .awaiting)
    }

    @Test mutating func automaticGroupsMaySwitchBetweenPolls() throws {
        let automatic = config(type: "Fallback")
        #expect(observe([], at: 0, automatic) == .awaiting)
        #expect(observe([try row("spare", at: 1)], at: 2, automatic) == .awaiting)
        #expect(observe([try row("stranger", at: 3)], at: 4, automatic) == .mismatch)
    }

    @Test func timestampsAndOldTemplates() throws {
        let date = try #require(parseTimestamp("2026-12-17T05:30:08.740815-05:00"))
        #expect(abs(date.timeIntervalSince1970 - 1_797_503_408.740815) < 0.001)
        #expect(parseTimestamp("2026-12-17T10:30:08Z") == Date(timeIntervalSince1970: 1_797_503_408))
        #expect(parseTimestamp("yesterday") == nil)
        let rules = try #require(try fixture("template-rules")["rules"] as? [[String: Any]])
        #expect(!hasLegacyInboundRules(rules))
        #expect(hasLegacyInboundRules([rule("InName", pinnedInboundName, group)] + rules))
        #expect(hasLegacyInboundRules([rule("AND", "((InName,claude-pinned-local) && (IPCIDR,127.0.0.1/32))", "REJECT-DROP")]))
        #expect(!hasLegacyInboundRules([rule("InName", pinnedInboundName, group, disabled: true), rule("InName", "other", "DIRECT")]))
    }
}

@Suite struct ListenerOwnershipTests {
    private func le(_ value: Int) -> [UInt8] { (0..<4).map { UInt8(value >> (8 * $0) & 255) } }
    private func table(_ entries: [(port: Int, address: [UInt8], flag: UInt8, pid: Int, state: Int)]) -> [UInt8] {
        let header = le(24) + [UInt8](repeating: 0, count: 20)
        var data = header
        for entry in entries {
            var pcb = le(104) + le(0x10) + [UInt8](repeating: 0, count: 96)
            (pcb[18], pcb[19], pcb[44]) = (UInt8(entry.port >> 8), UInt8(entry.port & 255), entry.flag)
            pcb.replaceSubrange(76..<80, with: entry.address)
            var socket = le(104) + le(0x1) + [UInt8](repeating: 0, count: 96)
            socket.replaceSubrange(68..<72, with: le(entry.pid))
            var tcp = le(204) + le(0x20) + [UInt8](repeating: 0, count: 200) // padded to 208
            tcp.replaceSubrange(36..<40, with: le(entry.state))
            data += pcb + socket + le(32) + le(2) + [UInt8](repeating: 0, count: 24) + tcp
        }
        return data + header
    }

    @Test func parsesOnlyListeners() {
        let data = table([(17897, [127, 0, 0, 1], 1, 42, 1), (17897, [127, 0, 0, 1], 1, 43, 4), (17897, [0, 0, 0, 0], 2, 44, 1)])
        #expect(parseListeners(data) == [TCPListener(port: 17897, address: "127.0.0.1", pid: 42), TCPListener(port: 17897, address: nil, pid: 44)])
    }

    @Test func anyUnexpectedLayoutIsRefused() {
        let data = table([(17897, [127, 0, 0, 1], 1, 42, 1)])
        #expect(parseListeners([]) == nil && parseListeners(table([])) == nil)
        #expect(parseListeners(Array(data.dropLast(24))) == nil, "The trailer is missing")
        #expect(parseListeners(Array(data.prefix(200))) == nil)
        for (offset, value) in [(0, 32), (24, 60), (24, 0), (24, 5000), (28, 0x1), (128, 40), (132, 0x10)] {
            var changed = data
            changed.replaceSubrange(offset..<(offset + 4), with: le(value))
            #expect(parseListeners(changed) == nil, "offset \(offset)")
        }
    }

    @Test func conflictsAndFallback() {
        let good = TCPListener(port: 17897, address: "127.0.0.1", pid: 42)
        func owns(_ listeners: [TCPListener]?, _ text: String? = nil) -> Bool? {
            ownsListener(port: 17897, corePID: 42, kernel: { listeners }, netstat: { text })
        }
        #expect(owns([good, TCPListener(port: 80, address: "0.0.0.0", pid: 1)]) == true)
        #expect(owns([]) == false && owns([good, good]) == false)
        #expect(owns([good, TCPListener(port: 17897, address: "0.0.0.0", pid: 9)]) == false)
        #expect(owns([TCPListener(port: 17897, address: "127.0.0.1", pid: 9)]) == false)
        #expect(owns(nil, "tcp4 0 0 127.0.0.1.17897 *.* LISTEN 0 0 131072 131072 42 0") == true)
        #expect(owns(nil, "tcp46 0 0 *.17897 *.* LISTEN 0 0 131072 131072 42 0") == false)
        #expect(owns(nil, nil) == nil)
    }

    /// The private layout, checked against this Mac and against netstat.
    @Test func agreesWithARealSocket() throws {
        func listen(_ address: String) throws -> (Int32, Int) {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            var name = sockaddr_in()
            name.sin_family = sa_family_t(AF_INET)
            name.sin_addr.s_addr = inet_addr(address)
            var size = socklen_t(MemoryLayout<sockaddr_in>.size)
            let status = withUnsafeMutablePointer(to: &name) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, size) == 0 && Darwin.listen(fd, 1) == 0 && getsockname(fd, $0, &size) == 0
                }
            }
            try #require(status)
            return (fd, Int(UInt16(bigEndian: name.sin_port)))
        }
        for (address, expected) in [("127.0.0.1", true), ("0.0.0.0", false)] {
            let (fd, port) = try listen(address)
            defer { close(fd) }
            let listeners = try #require(kernelListeners(), "The sysctl layout changed; Guard falls back to netstat")
            #expect(listeners.filter { $0.port == port } == [TCPListener(port: port, address: address, pid: getpid())])
            #expect(ownsListener(port: port, corePID: getpid()) == expected)
            let table = listenerTable()
            let rows = table?.split(separator: "\n").filter { $0.hasPrefix("Proto") || $0.contains(".\(port) ") } ?? []
            #expect(ownsListener(port: port, corePID: getpid(), kernel: { nil }, netstat: { table }) == expected,
                    "netstat rows: \(rows.joined(separator: " | "))")
        }
    }
}

@Suite struct RouteMonitorTests {
    @Test func onlyChangesCount() {
        func message(_ type: Int32, version: Int32 = RTM_VERSION, length: UInt8 = 8) -> [UInt8] {
            [length, 0, UInt8(version), UInt8(type), 0, 0, 0, 0]
        }
        for type in [RTM_ADD, RTM_DELETE, RTM_CHANGE, RTM_NEWADDR, RTM_DELADDR, RTM_IFINFO] { #expect(RouteMonitor.isRelevant(message(type))) }
        #expect(!RouteMonitor.isRelevant(message(RTM_GET)), "Guard's own lookups must not trigger a check")
        #expect(!RouteMonitor.isRelevant(message(RTM_ADD, version: 99)) && !RouteMonitor.isRelevant(message(RTM_ADD, length: 200)))
        #expect(!RouteMonitor.isRelevant([]))
    }

    @Test func opensWithoutPrivilegesAndFailsQuietly() {
        #expect(RouteMonitor {}.start())
        #expect(!RouteMonitor {}.start(open: { -1 }))
    }

    @Test @MainActor func burstsAreMerged() async throws {
        var calls = 0
        let monitor = RouteMonitor { calls += 1 }
        for _ in 0..<100 { monitor.changed() }
        #expect(calls == 1)
        try await Task.sleep(nanoseconds: 600_000_000)
        #expect(calls == 2, "One trailing check covers the rest of the burst")
    }
}

@Suite struct DaemonStateTests {
    /// Runs the daemon's own state handling without polling, targets or notifications.
    @Test func logsNeverCallAnUnprovenListenerProtected() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".log")
        defer { try? FileManager.default.removeItem(at: file) }
        var settings = Settings()
        settings.pinnedProxy = PinnedProxy(port: 17897, group: group, allowedNodes: ["main"])
        settings.connectivity.enabled = false
        settings.targets.desktop.enabled = false
        settings.targets.cli.enabled = false
        let daemon = GuardDaemon(settings: settings, configPath: nil, dryRun: true, logger: GuardLogger(path: file.path))
        daemon.reading = true
        var sample = Snapshot(clashRunning: true, coreAvailable: true, directMode: false, systemProxy: false, tun: true)
        sample.pinnedSelection = "main"
        sample.listenerCheck = .awaiting
        func accept() { daemon.accept(sample, pinChecked: true, verified: nil, evidence: .active) }
        accept()
        #expect(daemon.lastDecision == .awaiting && !daemon.protectionVerified)
        #expect(!(try String(contentsOf: file, encoding: .utf8)).contains("protected"))
        sample.listenerCheck = .verified
        sample.bindingEvidence = .init(observedAt: Date(timeIntervalSince1970: 1_800_000_000), selection: "main")
        accept()
        #expect(daemon.lastDecision == .healthy && daemon.protectionVerified)
        sample.offlineReason = "selector-reject"
        accept()
        #expect(daemon.lastDecision == .offline && daemon.protectionVerified)
        let text = try String(contentsOf: file, encoding: .utf8)
        #expect(text.contains("State=protected listener=verified-by-connection"))
        #expect(text.contains("lastBindingEvidence=2027-01-15T08:00:00Z"))
        sample.pinnedIssue = .pinBinding
        sample.listenerCheck = .direct
        sample.directHazard = true
        accept()
        #expect(daemon.lastDecision == .pinBinding && !daemon.protectionVerified)
        #expect(!daemon.endsIncident(.awaiting), "Only a good connection settles a wrong binding")
        (sample.pinnedIssue, sample.listenerCheck, sample.directHazard, sample.offlineReason) = (nil, .verified, false, nil)
        accept()
        (sample.pinnedIssue, sample.listenerCheck) = (.pinPort, .unavailable)
        accept()
        #expect(!daemon.endsIncident(.pinPort) && daemon.endsIncident(.awaiting))
    }
}
