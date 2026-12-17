import Foundation

/// A quick check of the installed binary's safety-critical decisions on this Mac.
/// The full suite is `swift test`, which needs the package sources.
enum SelfTest {
    static func run() -> Bool {
        var failures = 0
        func check(_ name: String, _ passed: Bool) {
            print("\(passed ? "通过" : "失败")：\(name)")
            if !passed { failures += 1 }
        }
        let pin = PinnedProxy(port: 17897, group: "Pinned", allowedNodes: ["main"])
        func proxies(now: String) -> [String: [String: Any]] {
            ["Pinned": ["type": "Selector", "all": ["REJECT", "main"], "now": now],
             "main": ["type": "Vless"], "REJECT": ["type": "Reject"], "DIRECT": ["type": "Direct"]]
        }
        check("专用组选择", verifiedSelection(pin, proxies: proxies(now: "main")) == "main" &&
            verifiedSelection(pin, proxies: proxies(now: "DIRECT")) == nil)

        let domains = defaultProtectedDomains
        let none = ClaudeProcessProfile(paths: [])
        let good = domains.map { ["type": "DomainSuffix", "payload": $0, "proxy": "Pinned"] }
        let unrelated = [["type": "DomainSuffix", "payload": "example.com", "proxy": "DIRECT"]]
        let opaque = [["type": "RuleSet", "payload": "x", "proxy": "DIRECT"]]
        func verdict(_ rules: [[String: Any]]) -> RuleVerdict { RuleMatcher(rules).verdict(domains: domains, group: "Pinned", processes: none) }
        var opaqueRejected = false
        if case .unverifiable = verdict(opaque + good) { opaqueRejected = true }
        check("分流规则模拟", verdict(unrelated + good) == .pinned && opaqueRejected && verdict([]) != .pinned)

        let unsafeUDP = RuleMatcher(good + [["type": "Match", "payload": "", "proxy": "DIRECT"]])
        check("UDP 直连回退", unsafeUDP.verdict(domains: domains, group: "Pinned", processes: none, skipGroupUDP: true) != .pinned)
        check("配置缺少专用代理时拒绝启动", (try? Settings.parse(Data("{}".utf8))) == nil)

        let on = Snapshot(clashRunning: true, coreAvailable: true, directMode: false, systemProxy: false, tun: true)
        var off = on, direct = on, closed = on
        off.tun = false
        direct.directMode = true
        closed.clashRunning = false
        check("状态判断", decide(on, policy: .tun) == .healthy && decide(off, policy: .tun) == .tunOff &&
            decide(direct, policy: .tun) == .direct && decide(closed, policy: .tun) == .clashClosed)

        var planner = ActionPlanner()
        let action = ActionSettings(mode: .enforce)
        func step(_ decision: Decision, _ now: Double) -> ActionPlanner.Step {
            planner.next(decision: decision, immediate: decision.isImmediate, verified: !decision.shouldTerminate,
                         hasTargets: true, settings: action, now: now)
        }
        check("倒计时与立即退出", step(.pinPort, 0) == .warn(seconds: 10) && step(.healthy, 5) == .recovered &&
            step(.pinPort, 6) == .warn(seconds: 10) && step(.pinPort, 16) == .terminate && step(.tunOff, 17) == .terminate)

        check("内核进程识别", executablePath(for: getpid()).map {
            ApplicationProcessMonitor(expectedPaths: [$0]).isRunning() } == true && processOwner(getpid()) == getuid())
        check("系统监听表可读", kernelListeners() != nil || listenerTable() != nil)
        return failures == 0
    }
}
