import Foundation

/// What the executables of Claude look like to Mihomo's PROCESS-* rules.
struct ClaudeProcessProfile: Equatable {
    /// Representative executable paths; each is simulated as its own flow.
    var paths: [String]

    static func make(targets: TargetSettings, running: [String] = []) -> ClaudeProcessProfile {
        var paths = Set(running)
        if targets.desktop.enabled {
            let app = "/Applications/Claude.app/Contents/"
            paths.insert(app + "MacOS/Claude")
            for helper in ["Claude Helper", "Claude Helper (Renderer)", "Claude Helper (GPU)", "Claude Helper (Plugin)"] {
                paths.insert(app + "Frameworks/\(helper).app/Contents/MacOS/\(helper)")
            }
        }
        if targets.cli.enabled {
            for pattern in targets.cli.pathPatterns {
                // The native installer names the binary after its version.
                paths.insert(expandHome(pattern).replacingOccurrences(of: "*", with: "1.0.0"))
            }
            if !targets.cli.nodeScriptMarkers.isEmpty { paths.insert("/opt/homebrew/bin/node") }
        }
        return ClaudeProcessProfile(paths: paths.sorted())
    }
}

enum RuleVerdict: Equatable {
    case pinned
    /// A rule certainly sends protected traffic elsewhere. `target` is nil when no rule matches.
    case misrouted(target: String?, detail: String)
    /// An opaque rule might take the traffic first.
    case unverifiable(detail: String)
}

/// Simulates Mihomo's ordered first-match evaluation over the `/rules` reply.
struct RuleMatcher {
    enum Match { case no, maybe, yes }

    struct Flow {
        let host: String
        let udp: Bool
        /// nil models a connection for which Mihomo found no process.
        let process: String?
    }

    indirect enum Condition: Equatable {
        case domain(String), suffix(String), keyword(String), wildcard(String), regex(String)
        case processName(String), processPath(String)
        case processNameWildcard(String), processPathWildcard(String)
        case processNameRegex(String), processPathRegex(String)
        case network(udp: Bool), port(String)
        case and([Condition]), or([Condition]), not(Condition)
        case always, never, opaque
    }

    struct Rule: Equatable {
        let index: Int
        let type: String
        let condition: Condition
        let target: String
    }

    let rules: [Rule]
    static let blockedTargets: Set<String> = ["REJECT", "REJECT-DROP"]

    init(_ raw: [[String: Any]]) {
        rules = raw.enumerated().compactMap { index, item in
            guard (item["extra"] as? [String: Any])?["disabled"] as? Bool != true else { return nil }
            let type = item["type"] as? String ?? ""
            let target = item["proxy"] as? String ?? ""
            // PASS tells Mihomo to continue with the next rule.
            guard target != "PASS" else { return nil }
            return Rule(index: index, type: type, condition: Self.parse(type: type, payload: item["payload"] as? String ?? ""), target: target)
        }
    }

    static func parse(type: String, payload: String) -> Condition {
        let lower = payload.lowercased()
        switch type.lowercased().replacingOccurrences(of: "-", with: "") {
        case "domain": return .domain(lower)
        case "domainsuffix": return .suffix(lower)
        case "domainkeyword": return .keyword(lower)
        case "domainwildcard": return .wildcard(lower)
        case "domainregex": return .regex(payload)
        case "processname": return .processName(lower)
        case "processpath": return .processPath(lower)
        case "processnamewildcard": return .processNameWildcard(lower)
        case "processpathwildcard": return .processPathWildcard(lower)
        case "processnameregex": return .processNameRegex(payload)
        case "processpathregex": return .processPathRegex(payload)
        case "network":
            return ["tcp", "udp"].contains(lower) ? .network(udp: lower == "udp") : .opaque
        case "dstport": return .port(payload)
        case "match": return .always
        case "ipcidr", "ipcidr6": return isLocalNetwork(lower) ? .never : .opaque
        case "geoip": return ["private", "lan"].contains(lower) ? .never : .opaque
        case "geosite": return lower == "private" ? .never : .opaque
        case "and": return members(payload, separator: " && ").map(Condition.and) ?? .opaque
        case "or": return members(payload, separator: " || ").map(Condition.or) ?? .opaque
        case "not":
            guard payload.hasPrefix("(!("), payload.hasSuffix("))") else { return .opaque }
            return member(String(payload.dropFirst(2).dropLast())).map(Condition.not) ?? .opaque
        default: return .opaque
        }
    }

    /// Splits "((Type,payload) && (Type,payload))" at the outermost level.
    private static func members(_ payload: String, separator: String) -> [Condition]? {
        guard payload.hasPrefix("("), payload.hasSuffix(")") else { return nil }
        let characters = Array(payload.dropFirst().dropLast())
        let mark = Array(separator)
        var depth = 0, index = 0
        var parts: [String] = [], current = ""
        while index < characters.count {
            if depth == 0, characters[index...].starts(with: mark) {
                parts.append(current)
                current = ""
                index += mark.count
                continue
            }
            if characters[index] == "(" { depth += 1 }
            if characters[index] == ")" { depth -= 1 }
            guard depth >= 0 else { return nil }
            current.append(characters[index])
            index += 1
        }
        parts.append(current)
        guard depth == 0 else { return nil }
        let conditions = parts.compactMap(member)
        return conditions.count == parts.count ? conditions : nil
    }

    private static func member(_ text: String) -> Condition? {
        guard text.hasPrefix("("), text.hasSuffix(")"), let comma = text.firstIndex(of: ",") else { return nil }
        let type = String(text[text.index(after: text.startIndex)..<comma])
        let payload = String(text[text.index(after: comma)...].dropLast())
        guard !type.contains("("), !["match", "subrules"].contains(type.lowercased()) else { return nil }
        return parse(type: type, payload: payload)
    }

    /// Loopback and LAN ranges cannot be the public address of a Claude service.
    /// 198.18.0.0/15 is excluded because Mihomo uses it for fake-ip.
    private static func isLocalNetwork(_ cidr: String) -> Bool {
        let parts = cidr.split(separator: "/")
        guard parts.count == 2, let bits = Int(parts[1]) else { return false }
        let address = String(parts[0])
        if address.contains(":") {
            return (address == "::1" && bits == 128) || ((address.hasPrefix("fc") || address.hasPrefix("fd")) && bits >= 7) ||
                (address.hasPrefix("fe80") && bits >= 10)
        }
        let octets = address.split(separator: ".").compactMap { Int($0) }
        guard octets.count == 4 else { return false }
        switch (octets[0], octets[1]) {
        case (10, _), (127, _): return bits >= 8
        case (172, 16...31): return bits >= 12
        case (192, 168), (169, 254): return bits >= 16
        case (100, 64...127): return bits >= 10
        case (224...239, _): return bits >= 4
        default: return false
        }
    }

    static func evaluate(_ condition: Condition, _ flow: Flow) -> Match {
        func known(_ value: Bool) -> Match { value ? .yes : .no }
        func expression(_ pattern: String, _ value: String) -> Match {
            guard let regex = try? NSRegularExpression(pattern: pattern, options: .caseInsensitive) else { return .maybe }
            return known(regex.firstMatch(in: value, range: NSRange(value.startIndex..., in: value)) != nil)
        }
        let path = flow.process?.lowercased()
        let name = path.map { ($0 as NSString).lastPathComponent }
        switch condition {
        case .domain(let value): return known(flow.host == value)
        case .suffix(let value): return known(flow.host == value || flow.host.hasSuffix("." + value))
        case .keyword(let value): return known(flow.host.contains(value))
        case .wildcard(let value): return known(globMatches(value, flow.host))
        case .regex(let value): return expression(value, flow.host)
        // Without a process Mihomo compares against an empty string.
        case .processName(let value): return known((name ?? "") == value)
        case .processPath(let value): return known((path ?? "") == value)
        case .processNameWildcard(let value): return known(globMatches(value, name ?? ""))
        case .processPathWildcard(let value): return known(globMatches(value, path ?? ""))
        case .processNameRegex(let value): return expression(value, name ?? "")
        case .processPathRegex(let value): return expression(value, path ?? "")
        case .network(let udp): return known(udp == flow.udp)
        case .port(let value): return portListContains(value, 443)
        case .and(let items):
            let results = items.map { evaluate($0, flow) }
            return results.contains(.no) ? .no : (results.contains(.maybe) ? .maybe : .yes)
        case .or(let items):
            let results = items.map { evaluate($0, flow) }
            return results.contains(.yes) ? .yes : (results.contains(.maybe) ? .maybe : .no)
        case .not(let item):
            switch evaluate(item, flow) {
            case .yes: return .no
            case .no: return .yes
            case .maybe: return .maybe
            }
        case .always: return .yes
        case .never: return .no
        case .opaque: return .maybe
        }
    }

    /// Claude's services are HTTPS, so every simulated flow uses port 443.
    private static func portListContains(_ list: String, _ port: Int) -> Match {
        for part in list.split(whereSeparator: { $0 == "/" || $0 == "," }) {
            let bounds = part.split(separator: "-").map { Int($0.trimmingCharacters(in: .whitespaces)) }
            guard (1...2).contains(bounds.count), let low = bounds[0], let high = bounds[bounds.count - 1] else { return .maybe }
            if low <= port && port <= high { return .yes }
        }
        return .no
    }

    func verdict(for flow: Flow, group: String) -> RuleVerdict {
        for rule in rules {
            let match = Self.evaluate(rule.condition, flow)
            if match == .no { continue }
            if rule.target == group {
                // A possible match here is harmless: either way the flow must
                // still reach the group through a later, certain match.
                if match == .yes { return .pinned }
                continue
            }
            let place = "rule#\(rule.index):\(rule.type) host=\(flow.host) \(flow.udp ? "udp" : "tcp")"
            if Self.blockedTargets.contains(rule.target) {
                // A block never leaks. Blocking QUIC is the recommended setup and
                // opaque ad-block lists may stay in front of the Claude rules.
                if match == .maybe { continue }
                if flow.udp { return .pinned }
            }
            return match == .yes ? .misrouted(target: rule.target, detail: place) : .unverifiable(detail: place)
        }
        return .misrouted(target: nil, detail: "no-match host=\(flow.host)")
    }

    /// Every protected domain, a sample subdomain, and any subdomain that the
    /// rules themselves single out must end in the pinned group.
    func verdict(domains: [String], group: String, processes: ClaudeProcessProfile) -> RuleVerdict {
        var hosts = Set(domains + domains.map { "api." + $0 })
        func collect(_ condition: Condition) {
            switch condition {
            case .domain(let value), .suffix(let value):
                if isProtectedHost(value, domains: domains) { hosts.insert(value) }
            case .and(let items), .or(let items): items.forEach(collect)
            case .not(let item): collect(item)
            default: break
            }
        }
        rules.forEach { collect($0.condition) }
        var uncertain: RuleVerdict?
        for host in hosts.sorted() {
            for udp in [false, true] {
                for process in [nil] + processes.paths.map(Optional.some) {
                    let result = verdict(for: Flow(host: host, udp: udp, process: process), group: group)
                    switch result {
                    case .pinned: continue
                    case .misrouted: return result
                    case .unverifiable: uncertain = uncertain ?? result
                    }
                }
            }
        }
        return uncertain ?? .pinned
    }

    /// Mihomo skips a matched rule when its outbound cannot carry UDP and goes on
    /// to the next one. True if QUIC to a protected host would then be allowed out.
    func quicEscapes(domains: [String], group: String) -> Bool {
        let remaining = rules.filter { $0.target != group }
        return domains.contains { host in
            let flow = Flow(host: host, udp: true, process: nil)
            for rule in remaining {
                let match = Self.evaluate(rule.condition, flow)
                if match == .no || (match == .maybe && Self.blockedTargets.contains(rule.target)) { continue }
                return !Self.blockedTargets.contains(rule.target)
            }
            return true
        }
    }

    /// The certain TCP target for a host, or nil if an opaque rule may precede it.
    func certainTarget(for host: String) -> String? {
        let flow = Flow(host: host, udp: false, process: nil)
        for rule in rules {
            switch Self.evaluate(rule.condition, flow) {
            case .yes: return rule.target
            case .maybe: return nil
            case .no: continue
            }
        }
        return nil
    }
}

/// `/rules` rarely changes; only its hit counters do. Reuse the last verdict
/// while the parsed rules and inputs are equal.
final class RuleVerdictCache {
    private var rules: [RuleMatcher.Rule] = []
    private var domains: [String] = []
    private var group = ""
    private var processes = ClaudeProcessProfile(paths: [])
    private var cached: RuleVerdict?

    func verdict(_ raw: [[String: Any]], domains: [String], group: String, processes: ClaudeProcessProfile) -> RuleVerdict {
        let matcher = RuleMatcher(raw)
        if let cached, matcher.rules == rules, domains == self.domains, group == self.group, processes == self.processes {
            return cached
        }
        let result = matcher.verdict(domains: domains, group: group, processes: processes)
        (rules, self.domains, self.group, self.processes, cached) = (matcher.rules, domains, group, processes, result)
        return result
    }
}
