import Foundation
import Testing
@testable import GuardCore

@Suite struct RuleMatcherTests {
    @Test func acceptsDomainRulesAnywhereBeforeAConflict() {
        #expect(verdict(domainRules) == .pinned)
        let unrelated = [rule("DomainSuffix", "example.com", "DIRECT"), rule("Domain", "cn.bing.com", "PROXY"),
                         rule("DomainKeyword", "stun", "REJECT"), rule("ProcessName", "WeChat", "DIRECT")]
        #expect(verdict(unrelated + domainRules) == .pinned)
        // ads1.claude.ai is a possible match.
        #expect(verdict([rule("DomainRegex", "^ads[0-9]+\\.", "DIRECT")] + domainRules).isUnverifiable)
        #expect(verdict(unrelated + domainRules + [rule("RuleSet", "x", "DIRECT"), rule("Match", "", "DIRECT")]) == .pinned)
    }

    @Test func rejectsMissingOrWrongTargets() {
        #expect(verdict([]).isMisrouted)
        #expect(verdict(Array(domainRules.dropFirst())).isMisrouted)
        #expect(verdict(Array(domainRules.dropFirst()) + [rule("Match", "", "DIRECT")]).isMisrouted)
        #expect(verdict([rule("DomainSuffix", "claude.ai", "DIRECT")] + domainRules).isMisrouted)
        #expect(verdict([rule("DomainKeyword", "anthropic", "PROXY")] + domainRules).isMisrouted)
        #expect(verdict([rule("DomainWildcard", "*.claude.ai", "PROXY")] + domainRules).isMisrouted)
        #expect(verdict([rule("DomainRegex", "claude", "PROXY")] + domainRules).isMisrouted)
        #expect(verdict([rule("Match", "", "PROXY")] + domainRules).isMisrouted)
        #expect(verdict([rule("DomainSuffix", "claude.ai", "REJECT")] + domainRules).isMisrouted)
    }

    @Test func catchesASubdomainThatTheSamplesWouldMiss() {
        #expect(verdict([rule("Domain", "statsig.anthropic.com", "DIRECT")] + domainRules).isMisrouted)
        #expect(verdict([rule("AND", "((Network,tcp) && (Domain,x.claude.ai))", "DIRECT")] + domainRules).isMisrouted)
    }

    @Test func ignoresDisabledAndPassRules() {
        #expect(verdict([rule("Match", "", "DIRECT", disabled: true), rule("Match", "", "PASS")] + domainRules) == .pinned)
        var disabled = domainRules
        disabled[0] = rule("DomainSuffix", "claude.ai", group, disabled: true)
        #expect(verdict(disabled).isMisrouted)
    }

    @Test(arguments: ["RuleSet", "GeoSite", "IPCIDR", "GeoIP", "IPASN", "InName", "SubRules", "SomethingNew"])
    func opaqueRulesFailClosed(type: String) {
        #expect(verdict([rule(type, "8.8.8.0/24", "DIRECT")] + domainRules).isUnverifiable)
        #expect(verdict([rule(type, "8.8.8.0/24", group)] + domainRules) == .pinned)
        // A possible block cannot leak, so ad-block lists may come first.
        #expect(verdict([rule(type, "8.8.8.0/24", "REJECT")] + domainRules) == .pinned)
        // An opaque match alone does not prove that a domain is covered.
        #expect(verdict([rule(type, "8.8.8.0/24", group)]).isMisrouted)
    }

    @Test func certainMisrouteWinsOverUncertainty() {
        #expect(verdict([rule("RuleSet", "x", "DIRECT")] + domainRules.dropLast()).isUnverifiable)
        #expect(verdict(Array(domainRules.dropFirst()) + [rule("DomainSuffix", "ai", "DIRECT"), rule("RuleSet", "x", "DIRECT")]).isMisrouted)
    }

    @Test func localNetworksCannotMatch() {
        for range in ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"] {
            #expect(verdict([rule("IPCIDR", range, "DIRECT")] + domainRules) == .pinned, "\(range)")
        }
        for range in ["0.0.0.0/0", "10.0.0.0/7", "198.18.0.0/15", "172.0.0.0/8", "::/0", "bad"] {
            #expect(verdict([rule("IPCIDR", range, "DIRECT")] + domainRules).isUnverifiable, "\(range)")
        }
    }

    @Test func processRules() {
        #expect(verdict([rule("ProcessName", "claude", group)] + domainRules) == .pinned)
        #expect(verdict([rule("ProcessName", "Claude", "DIRECT")] + domainRules).isMisrouted)
        #expect(verdict([rule("ProcessNameWildcard", "claude*", "DIRECT")] + domainRules).isMisrouted)
        #expect(verdict([rule("ProcessPathRegex", "/Claude\\.app/", "DIRECT")] + domainRules).isMisrouted)
        #expect(verdict([rule("ProcessPath", "/usr/bin/wget", "DIRECT")] + domainRules) == .pinned)
        // Browsers and unattributed connections still depend on domain rules.
        #expect(verdict([rule("ProcessPathRegex", "claude", group)]).isMisrouted)
    }

    @Test func logicRules() {
        let quic = "((Network,udp) && (DstPort,443) && (DomainSuffix,claude.ai))"
        #expect(verdict([rule("AND", quic, "REJECT")] + domainRules) == .pinned)
        #expect(verdict([rule("AND", quic, "DIRECT")] + domainRules).isMisrouted)
        #expect(verdict([rule("AND", "((Network,udp) && (DstPort,443))", "REJECT")] + domainRules) == .pinned)
        // One impossible member settles an AND even beside an opaque one.
        #expect(verdict([rule("AND", "((GeoSite,cn) && (DomainSuffix,example.com))", "DIRECT")] + domainRules) == .pinned)
        #expect(verdict([rule("AND", "((GeoSite,cn) && (Network,tcp))", "DIRECT")] + domainRules).isUnverifiable)
        #expect(verdict([rule("OR", "((Domain,a.com) || (AND,((Domain,b.com) && (DstPort,80))))", "DIRECT")] + domainRules) == .pinned)
        #expect(verdict([rule("NOT", "(!(DomainSuffix,example.com))", "DIRECT")] + domainRules).isMisrouted)
        #expect(verdict([rule("AND", "broken((", "DIRECT")] + domainRules).isUnverifiable)
    }

    /// Fixture: `/rules` of Mihomo 1.19.33 running Claude-Clash/clash-verge.js.
    @Test func acceptsTheShippedTemplate() throws {
        let rules = try #require(try fixture("template-rules")["rules"] as? [[String: Any]])
        #expect(verdict(rules) == .pinned)
        let matcher = RuleMatcher(rules)
        #expect(matcher.verdict(domains: defaultProtectedDomains, group: group, processes: allProcesses, skipGroupUDP: true) == .pinned)
        #expect(matcher.rules.first { $0.type == "OR" }?.condition ==
            .or([.network(udp: true), .and([.domain("a.example"), .port("80/8000-9000")])]))
        #expect(matcher.rules.first { $0.type == "NOT" }?.condition == .not(.suffix("claude.ai")))

        let proxies = try #require(try fixture("template-proxies")["proxies"] as? [String: [String: Any]])
        var pin = PinnedProxy(port: 17897, group: group, allowedNodes: ["n1", "n2"], allowedNodeTypes: ["Vless", "Trojan"])
        #expect(verifiedSelection(pin, proxies: proxies) == "n1")
        pin.allowedNodeTypes = ["Vless"]
        #expect(verifiedSelection(pin, proxies: proxies) == nil)
        #expect(leadsToDirect("GLOBAL", proxies: proxies) && !leadsToDirect(group, proxies: proxies))
    }

    /// The Clash script and the built-in list must not drift apart.
    @Test func clashScriptCoversEveryDefaultDomain() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let script = try String(contentsOf: root.appendingPathComponent("Claude-Clash/clash-verge.js"), encoding: .utf8)
        let list = try #require(script.components(separatedBy: "var CLAUDE_DOMAINS = [").last?.components(separatedBy: "]").first)
        let domains = list.components(separatedBy: "\"").enumerated().filter { $0.offset % 2 == 1 }.map(\.element)
        #expect(domains == defaultProtectedDomains)
    }

    @Test func quicFallthrough() {
        let catchAll = [rule("Match", "", "DIRECT")]
        #expect(RuleMatcher(domainRules + catchAll).verdict(domains: defaultProtectedDomains, group: group, processes: allProcesses, skipGroupUDP: true).isMisrouted)
        let blocked = [rule("AND", "((Network,udp) && (DstPort,443))", "REJECT")]
        #expect(RuleMatcher(domainRules + blocked + catchAll).verdict(domains: defaultProtectedDomains, group: group, processes: allProcesses, skipGroupUDP: true) != .pinned)
    }

    @Test func verdictCacheFollowsRuleChanges() {
        let cache = RuleVerdictCache()
        func check(_ rules: [[String: Any]]) -> RuleVerdict {
            cache.verdict(rules, domains: defaultProtectedDomains, group: group, processes: allProcesses)
        }
        #expect(check(domainRules) == .pinned)
        #expect(check(domainRules) == .pinned)
        #expect(check([]).isMisrouted)
        #expect(check(domainRules) == .pinned)
    }

    @Test func ruleCacheIgnoresOnlyHitCounters() {
        let cache = RuleVerdictCache()
        func check(_ rules: [[String: Any]]) -> RuleVerdict {
            cache.verdict(rules, domains: defaultProtectedDomains, group: group, processes: allProcesses)
        }
        func extra(_ value: [String: Any]) -> [[String: Any]] {
            domainRules.map { $0.merging(["extra": value]) { $1 } }
        }
        #expect(check(extra(["disabled": false, "hitCount": 1])) == .pinned)
        let revision = cache.revision
        #expect(check(extra(["disabled": false, "hitCount": 2])) == .pinned && cache.revision == revision)
        #expect(check(extra(["disabled": true, "hitCount": 2])).isMisrouted && cache.revision == revision + 1)
        #expect(check(domainRules) == .pinned)
        var retargeted = domainRules
        retargeted[0]["proxy"] = "DIRECT"
        #expect(check(retargeted).isMisrouted)
        #expect(check([rule("DomainKeyword", "claude", "DIRECT")] + domainRules).isMisrouted)
    }
}
