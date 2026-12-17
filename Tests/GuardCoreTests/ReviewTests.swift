import Foundation
import Testing
@testable import GuardCore

@Suite struct ReviewTests {
    @Test("两个精确域名无法覆盖全部子域名")
    func exactDomainsDontCoverAllSubdomains() {
        let two = [rule("Domain", "claude.ai", group), rule("Domain", "api.claude.ai", group)]
        let rules = two + Array(domainRules.dropFirst()) + [rule("Match", "", "DIRECT")]
        let flow = RuleMatcher.Flow(host: "www.claude.ai", udp: false, process: nil)
        #expect(RuleMatcher(rules).verdict(for: flow, group: group).isMisrouted)
        #expect(verdict(rules) != .pinned)
    }

    @Test("关键字直连规则可能只影响某个子域名")
    func catchesKeywordOnSubdomain() {
        let rules = [rule("DomainKeyword", "statsig", "DIRECT")] + domainRules
        let flow = RuleMatcher.Flow(host: "statsig.anthropic.com", udp: false, process: nil)
        #expect(RuleMatcher(rules).verdict(for: flow, group: group).isMisrouted)
        #expect(verdict(rules) != .pinned)
    }

    @Test("已识别的浏览器连接走直连时不能判为已保护")
    func browserFlowConflict() {
        let path = "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
        let rules = [rule("ProcessName", "Google Chrome Helper", "DIRECT")] + domainRules
        let flow = RuleMatcher.Flow(host: "claude.ai", udp: false, process: path)
        let rows: [[String: Any]] = [["chains": ["DIRECT"], "metadata": ["host": flow.host, "processPath": path]]]
        let observed = parseConnections(rows, domains: defaultProtectedDomains, claudePatterns: [],
                                        browserPatterns: TargetSettings().browsers.pathPatterns)
        #expect(observed.browsers == ["Google Chrome"])
        #expect(observed.unsafeBrowsers == ["Google Chrome"])
        #expect(RuleMatcher(rules).verdict(for: flow, group: group).isMisrouted)
        #expect(verdict(rules) != .pinned)
    }

    @Test("热重载时丢失专用代理配置应保留旧设置")
    func missingPinOnReload() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        var start = Settings()
        start.pinnedProxy = PinnedProxy(port: 17897, group: "G", allowedNodes: ["N"])
        start.socketPath = file.path + ".sock"
        start.connectivity.enabled = false
        start.targets.browsers.enabled = false
        start.targets.desktop.enabled = false
        start.targets.cli.enabled = false
        try JSONEncoder().encode(start).write(to: file)
        let daemon = GuardDaemon(settings: start, configPath: file.path, dryRun: true, logger: GuardLogger(path: nil))
        daemon.reading = true // 本测试只验证配置切换，阻止后台轮询。
        var changed = start
        changed.pinnedProxy = nil
        try JSONEncoder().encode(changed).write(to: file)
        let accepted = daemon.reload()
        #expect(!accepted && daemon.settings.pinnedProxy?.group == "G")
    }

    private func detectedAsClaude(_ arguments: [String]) -> Bool {
        let pid: pid_t = getpid() == 99999 ? 99998 : 99999
        let table = ProcessTable(list: { [pid] }, path: { _ in "/opt/homebrew/bin/node" },
                                 owner: { _ in 501 }, arguments: { _ in arguments })
        return findClaudeCLI(TargetSettings.CLI(), table: table, user: 501).contains(pid)
    }

    @Test("Node 内联代码引用包名不能成为退出目标")
    func nodeEvalIsNotClaude() {
        let argv = ["node", "-e", "const p = '@anthropic-ai/claude-code/cli.js'; setInterval(()=>{}, 2000)"]
        #expect(!detectedAsClaude(argv))
    }

    @Test("Node 预加载参数不能掩盖实际入口脚本")
    func preloadValueIsNotTheMainScript() {
        let argv = ["node", "--require", "./hook.js", "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js"]
        #expect(detectedAsClaude(argv))
    }

    @Test("从仅提醒切换到强制模式，普通故障应重新开始倒计时")
    func actionModeChangeShouldStartCountdown() {
        var planner = ActionPlanner(), action = ActionSettings()
        action.mode = .alertOnly
        let first = planner.next(decision: .pinGroup, immediate: false, verified: false, hasTargets: true,
                                 settings: action, now: 1)
        #expect(first == .alert)
        action.mode = .enforce
        let second = planner.next(decision: .pinGroup, immediate: false, verified: false, hasTargets: true,
                                  settings: action, now: 20)
        #expect(second == .warn(seconds: 10))
    }

    @Test("某个域名走其他代理时，另一个域名的直连仍应优先处理")
    func firstNonDirectFailureDoesNotMaskDirect() {
        let rules = [rule("DomainSuffix", "anthropic.ai", "OTHER"),
                     rule("DomainSuffix", "claude.ai", "DIRECT")] + domainRules
        guard case .misrouted(let target, _) = verdict(rules) else {
            Issue.record("未识别出分流错误")
            return
        }
        #expect(leadsToDirect(target, proxies: ["OTHER": ["type": "Vless"]]))
    }
}
