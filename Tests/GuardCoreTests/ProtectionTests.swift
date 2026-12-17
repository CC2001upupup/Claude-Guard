import Foundation
import Testing
@testable import GuardCore

@Suite struct ProtectionTests {
    @Test func bindingRequiresAllThreeActiveRulesInOrder() throws {
        let rules = try #require(try fixture("template-rules")["rules"] as? [[String: Any]])
        #expect(ListenerProbe.hasBinding(rules, group: group))
        #expect(!ListenerProbe.hasBinding(Array(rules.dropFirst()), group: group))
        #expect(!ListenerProbe.hasBinding(rules, group: "another"))
        let profile = ClaudeProcessProfile.make(targets: TargetSettings(), includeBrowsers: false)
        let chrome = [rule("ProcessName", "Google Chrome Helper", "DIRECT")] + rules
        #expect(!ListenerProbe.hasBinding(chrome, group: group))
        #expect(ListenerProbe.hasBinding(chrome, group: group, noticeOnlyNames: profile.noticeOnlyNames))
        let other = [rule("ProcessName", "Claude Helper", "DIRECT")] + rules
        #expect(!ListenerProbe.hasBinding(other, group: group, noticeOnlyNames: profile.noticeOnlyNames))
        for i in 0..<3 {
            var changed = rules
            changed[i]["extra"] = ["disabled": true]
            #expect(!ListenerProbe.hasBinding(changed, group: group))
            changed[i]["extra"] = ["disabled": false]
            changed[i]["proxy"] = "DIRECT"
            #expect(!ListenerProbe.hasBinding(changed, group: group))
        }
    }

    @Test func probeRequiresItsOwnLiveConnection() {
        let metadata = ["network": "tcp", "sourceIP": "127.0.0.1", "destinationIP": "127.0.0.1", "inboundIP": "127.0.0.1",
                        "sourcePort": "55001", "destinationPort": "55002", "inboundPort": "17897", "inboundName": pinnedInboundName,
                        "specialProxy": "", "specialRules": ""]
        func evidence(_ changed: [String: String], _ chain: String = "REJECT-DROP") -> ListenerProbe.Result {
            let row: [String: Any] = ["rule": "AND", "rulePayload": ListenerProbe.payload, "chains": [chain],
                                      "metadata": metadata.merging(changed) { _, new in new }]
            return ListenerProbe.evidence([row], inbound: 17897, source: 55001, destination: 55002)
        }
        #expect(evidence([:]) == .verified)
        #expect(evidence(["sourcePort": "55003"]) == .unverified)
        #expect(evidence(["destinationPort": "55003"]) == .unverified)
        #expect(evidence(["inboundPort": "7897"]) == .unverified)
        #expect(evidence(["specialProxy": "DIRECT"]) == .direct)
        #expect(evidence([:], "DIRECT") == .direct)
        #expect(evidence(["inboundName": "ordinary"]) == .mismatch)
        #expect(evidence(["specialRules": "another"]) == .mismatch)
        #expect(evidence(["specialProxy": "another"]) == .mismatch)
    }

    @Test func selectorMustBlockWhenSelectionDisappears() {
        let pin = PinnedProxy(port: 17897, group: group, allowedNodes: ["main"])
        let old: [String: Any] = ["type": "Selector", "now": "main", "all": ["main", "REJECT"]]
        #expect(pinnedMembers(pin, group: old) == nil)
    }

    @Test func unsafeBrowserConnectionOnlyNotifies() {
        let path = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        let pin = PinnedProxy(port: 17897, group: group, allowedNodes: ["node"])
        func sample(_ chain: [String]) -> ConnectionSample {
            let rows: [[String: Any]] = [["chains": chain, "metadata": ["host": "example.org",
                "sniffHost": "a.b.claude.ai", "processPath": path]]]
            return parseConnections(rows, domains: defaultProtectedDomains, claudePatterns: [],
                                    browserPatterns: TargetSettings().browsers.pathPatterns, pin: pin)
        }
        #expect(sample(["node", group]).unsafeBrowsers.isEmpty)
        #expect(sample(["REJECT"]).unsafeBrowsers.isEmpty)
        for chain in [[], ["DIRECT"], ["node", "other"], ["other", group], ["DIRECT", group]] {
            #expect(sample(chain).unsafeBrowsers == ["Google Chrome"])
        }
        var options = Settings()
        options.pinnedProxy = pin
        options.action.mode = .enforce
        let delivered = DispatchSemaphore(value: 0)
        let daemon = GuardDaemon(settings: options, configPath: nil, dryRun: false,
                                 logger: GuardLogger(path: nil), notifier: Notifier { _ in delivered.signal() })
        daemon.observeBrowsers(sample(["DIRECT"]), now: 100)
        #expect(delivered.wait(timeout: .now() + 2) == .success)
        daemon.observeBrowsers(sample(["DIRECT"]), now: 101)
        #expect(daemon.lastBrowserNoticeAt == 100 && daemon.terminator.isIdle && daemon.lastDecision == nil)
        daemon.observeBrowsers(sample(["node", group]), now: 102)
        daemon.observeBrowsers(sample(["DIRECT"]), now: 103)
        #expect(daemon.lastBrowserNoticeAt == 103)
        let profile = ClaudeProcessProfile.make(targets: options.targets, includeBrowsers: false)
        #expect(verdict([rule("ProcessName", "Google Chrome", "DIRECT")] + domainRules, processes: profile) == .pinned)
    }

    @Test func udpFallthroughCoversProcessesAndSubdomains() {
        let batch = domainRules + [rule("Network", "udp", "REJECT"), rule("Match", "", "DIRECT")]
        let cache = RuleVerdictCache()
        for condition in ["(Domain,telemetry.claude.ai)", "(ProcessName,Claude Helper)", "(DomainKeyword,statsig)"] {
            let rules = [rule("AND", "((Network,udp) && \(condition))", "DIRECT")] + batch
            let raw = domainRules + rules
            #expect(cache.verdict(raw, domains: defaultProtectedDomains, group: group, processes: allProcesses) == .pinned)
            #expect(cache.verdict(raw, domains: defaultProtectedDomains, group: group, processes: allProcesses, skipGroupUDP: true).isMisrouted)
        }
        #expect(cache.verdict(batch, domains: defaultProtectedDomains, group: group, processes: allProcesses, skipGroupUDP: true) == .pinned)
    }

    @Test func udpRangesCanCoverEveryPortOrLeaveAGap() {
        func check(_ ports: String) -> RuleVerdict {
            let rules = domainRules + [rule("DstPort", ports, "REJECT"), rule("Match", "", "DIRECT")]
            return RuleMatcher(rules).verdict(domains: ["claude.ai"], group: group, processes: noProcesses, skipGroupUDP: true)
        }
        #expect(check("1-1023/1024-65535") == .pinned)
        #expect(check("1-1023/1025-65535").isMisrouted)
        #expect(check("1-65535") == .pinned)
    }

    @Test func priorityFollowsChangesInIndirectSelection() {
        let cache = RuleVerdictCache()
        let rules = [rule("DomainSuffix", "anthropic.ai", "A"), rule("DomainSuffix", "claude.ai", "B")] + domainRules
        for direct in ["B", "A", "B"] {
            let result = cache.verdict(rules, domains: defaultProtectedDomains, group: group, processes: noProcesses,
                                       directTargets: ["DIRECT", direct])
            guard case .misrouted(let target, _) = result else { Issue.record("Missing route"); return }
            #expect(target == direct)
        }
    }

    @Test func unavailableCoreEvidenceOverridesMissingListener() {
        var state = LocalCoreCheck()
        let sample = Snapshot(clashRunning: true, coreAvailable: false, directMode: false, systemProxy: false,
                              tun: false, pinnedIssue: .pinPort)
        #expect(state.decision(for: sample, policy: .tun, now: 0, verified: nil, evidence: .coreDown) == .coreStopped)
        #expect(state.decision(for: sample, policy: .tun, now: 1, verified: nil, evidence: .tunnelDown) == .tunOff)
    }

    @Test func onlyEntrypointsCount() {
        let marker = "@anthropic-ai/claude-code/cli.js"
        let script = "/usr/local/lib/node_modules/" + marker
        func check(_ args: [String], runtime: String = "node") -> Bool {
            isClaudeScript([runtime] + args, markers: [marker], runtime: runtime)
        }
        #expect(check(["-r", "hook", "--import=hook.mjs", "--", script, "-p"]))
        #expect(check(["--loader", "other", script]))
        #expect(check(["run", "--preload", "other", script], runtime: "bun"))
        for args in [["--eval", script], ["-p", script], ["-pe", script], ["--test", script], ["-", script],
                     ["--require", script, "other.js"], ["--unknown-option", script], ["other.js", script],
                     [script + ".bak"], ["not-" + marker], ["--eval=" + script]] {
            #expect(!check(args))
        }
    }

    @Test func alertModeCancelsPendingEscalation() throws {
        let child = Process(), ready = Pipe()
        child.executableURL = URL(fileURLWithPath: "/bin/sh")
        child.arguments = ["-c", "trap '' TERM; echo ready; while :; do /bin/sleep 0.1; done"]
        child.standardOutput = ready
        try child.run()
        defer { if child.isRunning { kill(child.processIdentifier, SIGKILL) }; child.waitUntilExit() }
        _ = ready.fileHandleForReading.availableData
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        var settings = Settings()
        settings.pinnedProxy = PinnedProxy(port: 17897, group: group, allowedNodes: ["N"])
        settings.connectivity.enabled = false
        settings.targets.browsers.enabled = false
        settings.action.mode = .enforce
        let daemon = GuardDaemon(settings: settings, configPath: file.path, dryRun: true, logger: GuardLogger(path: nil))
        daemon.reading = true
        let identity = try #require(CoreIdentity(pid: child.processIdentifier))
        daemon.terminator.terminate([CLIProcess(identity: identity)], reason: "test", grace: 1, now: 1)
        #expect(!daemon.terminator.isIdle)
        settings.action.mode = .alertOnly
        try JSONEncoder().encode(settings).write(to: file)
        #expect(daemon.reload())
        daemon.terminator.escalate(now: 3)
        #expect(daemon.terminator.isIdle && child.isRunning)
    }
}
