import Foundation

/// What the executables of Claude look like to Mihomo's PROCESS-* rules.
struct ClaudeProcessProfile: Equatable {
    /// Representative executable paths; each is simulated as its own flow.
    var paths: [String]

    static func make(targets: TargetSettings, running: [String] = [], includeBrowsers: Bool = true) -> ClaudeProcessProfile {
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
        // During enforcement, browser-only routes are handled by connection notices.
        if includeBrowsers && targets.browsers.enabled {
            let apps = ["Safari", "Google Chrome", "Chromium", "Microsoft Edge", "Firefox", "Arc",
                        "Brave Browser", "Vivaldi", "Opera", "Dia", "Zen"]
            var candidates = ["/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"]
            for app in apps {
                let base = "/Applications/\(app).app/Contents/"
                candidates.append(base + "MacOS/\(app)")
                for suffix in ["", " (Renderer)", " (GPU)", " (Plugin)"] {
                    let helper = "\(app) Helper\(suffix)"
                    candidates.append(base + "Frameworks/\(helper).app/Contents/MacOS/\(helper)")
                }
            }
            for path in candidates where targets.browsers.pathPatterns.contains(where: { globMatches($0, path) }) {
                paths.insert(path)
            }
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
        var remainingSubdomains = false
        var port: Int? = 443

        var description: String {
            let place = port == 443 ? "" : " port=\(port.map(String.init) ?? "any")"
            return "host=\(remainingSubdomains ? "*." : "")\(host)\(place) \(udp ? "udp" : "tcp")"
        }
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
    static let maximumPorts = 32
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
        case "inname":
            // The dedicated listener is bound to the group and skips all rules;
            // its connections are checked separately.
            return payload == pinnedInboundName ? .never : .opaque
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
        case .domain(let value): return known(!flow.remainingSubdomains && flow.host == value)
        case .suffix(let value): return known(flow.host == value || flow.host.hasSuffix("." + value))
        case .keyword(let value):
            if flow.host.contains(value) { return .yes }
            return flow.remainingSubdomains ? .maybe : .no
        case .wildcard(let value): return flow.remainingSubdomains ? .maybe : known(globMatches(value, flow.host))
        case .regex(let value): return flow.remainingSubdomains ? .maybe : expression(value, flow.host)
        // Without a process Mihomo compares against an empty string.
        case .processName(let value): return known((name ?? "") == value)
        case .processPath(let value): return known((path ?? "") == value)
        case .processNameWildcard(let value): return known(globMatches(value, name ?? ""))
        case .processPathWildcard(let value): return known(globMatches(value, path ?? ""))
        case .processNameRegex(let value): return expression(value, name ?? "")
        case .processPathRegex(let value): return expression(value, path ?? "")
        case .network(let udp): return known(udp == flow.udp)
        case .port(let value):
            guard let port = flow.port, let ranges = portRanges(value) else { return .maybe }
            return known(ranges.contains { $0.contains(port) })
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

    private static func portRanges(_ list: String) -> [ClosedRange<Int>]? {
        var ranges: [ClosedRange<Int>] = []
        for part in list.split(whereSeparator: { $0 == "/" || $0 == "," }) {
            let bounds = part.split(separator: "-", omittingEmptySubsequences: false).map { Int($0.trimmingCharacters(in: .whitespaces)) }
            guard (1...2).contains(bounds.count), let low = bounds[0], let high = bounds[bounds.count - 1],
                  low >= 0, low <= high, high <= 65535 else { return nil }
            ranges.append(low...high)
        }
        return ranges.isEmpty ? nil : ranges
    }

    func verdict(for flow: Flow, group: String, skipGroupUDP: Bool = false) -> RuleVerdict {
        for rule in rules {
            let match = Self.evaluate(rule.condition, flow)
            if match == .no { continue }
            if rule.target == group {
                if flow.udp && skipGroupUDP { continue }
                // A possible match here is harmless: either way the flow must
                // still reach the group through a later, certain match.
                if match == .yes { return .pinned }
                continue
            }
            let place = "rule#\(rule.index):\(rule.type) " + flow.description
            if Self.blockedTargets.contains(rule.target) {
                // A block never leaks. Blocking QUIC is the recommended setup and
                // opaque ad-block lists may stay in front of the Claude rules.
                if match == .maybe { continue }
                if flow.udp { return .pinned }
            }
            return match == .yes ? .misrouted(target: rule.target, detail: place) : .unverifiable(detail: place)
        }
        return .misrouted(target: nil, detail: "no-match " + flow.description)
    }

    /// Split the domain space at every literal boundary. For the rest of each
    /// suffix, an earlier regex, wildcard or keyword cannot prove full coverage.
    func verdict(domains: [String], group: String, processes: ClaudeProcessProfile,
                 skipGroupUDP: Bool = false, directTargets: Set<String> = ["DIRECT"]) -> RuleVerdict {
        var suffixes = Set(domains)
        var hosts = Set(domains + domains.map { "api." + $0 })
        var keywords = Set<String>()
        var ports: Set<Int> = [1, 80, 443]
        func collect(_ condition: Condition, examples: Bool) {
            switch condition {
            case .domain(let value), .suffix(let value):
                if isProtectedHost(value, domains: domains) {
                    hosts.insert(value)
                    if case .suffix = condition { suffixes.insert(value) }
                }
            case .port(let value):
                // Match results only change at range boundaries. Bound the
                // number of simulations for large unrelated subscription lists.
                if ports.count <= Self.maximumPorts, let ranges = Self.portRanges(value) {
                    for range in ranges where ports.count <= Self.maximumPorts {
                        ports.insert(max(1, range.lowerBound))
                        if range.upperBound < 65535 { ports.insert(range.upperBound + 1) }
                    }
                }
            case .keyword(let value):
                // Concrete examples distinguish confirmed routes from possible matches.
                // Safety does not depend on finding an example.
                if examples, keywords.count < 32, value.range(of: "^[a-z0-9][a-z0-9-]{0,62}$", options: .regularExpression) != nil {
                    keywords.insert(value)
                }
            case .and(let items), .or(let items): items.forEach { collect($0, examples: examples) }
            case .not(let item): collect(item, examples: examples)
            default: break
            }
        }
        for rule in rules { collect(rule.condition, examples: !Self.blockedTargets.contains(rule.target)) }
        for keyword in keywords {
            for domain in domains { hosts.insert(keyword + "." + domain) }
        }
        let paths = [nil] + processes.paths.map(Optional.some)
        var uncertain: RuleVerdict?
        var wrong: RuleVerdict?
        let classes = hosts.sorted().map { ($0, false) } + suffixes.sorted().map { ($0, true) }
        // Port nil stands for "any other port": rules on ports become possible
        // matches, so the verdict turns unverifiable instead of wrongly passing.
        let others: [Int?] = ports.count > Self.maximumPorts ? [80, nil] : ports.sorted().filter { $0 != 443 }
        var transports: [(Bool, Int?)] = [(false, 443), (true, 443)] + others.map { (false, $0) }
        if skipGroupUDP { transports += others.map { (true, $0) } }
        for (host, remaining) in classes {
            for (udp, port) in transports {
                for process in paths {
                    let flow = Flow(host: host, udp: udp, process: process, remainingSubdomains: remaining, port: port)
                    let result = verdict(for: flow, group: group, skipGroupUDP: skipGroupUDP)
                    switch result {
                    case .pinned: continue
                    case .misrouted(let target, let detail):
                        guard port != nil else {
                            uncertain = uncertain ?? .unverifiable(detail: detail)
                            continue
                        }
                        if target.map(directTargets.contains) ?? true { return result }
                        wrong = wrong ?? result
                    case .unverifiable: uncertain = uncertain ?? result
                    }
                }
            }
        }
        return wrong ?? uncertain ?? .pinned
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

/// `/rules` rarely changes; only its hit counters do. Parse the rules only when
/// a field that `RuleMatcher` reads has changed, and reuse the last verdict
/// while the parsed rules and inputs are equal.
final class RuleVerdictCache {
    /// Exactly the fields that `RuleMatcher.init` reads.
    private struct Source: Equatable {
        let type: String?, payload: String?, target: String?, disabled: Bool
        init(_ raw: [String: Any]) {
            type = raw["type"] as? String
            payload = raw["payload"] as? String
            target = raw["proxy"] as? String
            disabled = (raw["extra"] as? [String: Any])?["disabled"] as? Bool == true
        }
    }
    private var sources: [Source]?
    private var matcher = RuleMatcher([])
    private var domains: [String] = []
    private var group = ""
    private var processes = ClaudeProcessProfile(paths: [])
    private var skipGroupUDP = false
    private var directTargets = Set<String>()
    private var cached: RuleVerdict?
    /// Changes whenever the active rules do.
    private(set) var revision = 0

    func verdict(_ raw: [[String: Any]], domains: [String], group: String, processes: ClaudeProcessProfile,
                 skipGroupUDP: Bool = false, directTargets: Set<String> = ["DIRECT"]) -> RuleVerdict {
        let current = raw.map(Source.init)
        if current != sources {
            let updated = RuleMatcher(raw)
            sources = current
            if updated.rules != matcher.rules {
                matcher = updated
                cached = nil
                revision += 1
            }
        }
        if let cached, domains == self.domains, group == self.group, processes == self.processes,
           skipGroupUDP == self.skipGroupUDP, directTargets == self.directTargets {
            return cached
        }
        let result = matcher.verdict(domains: domains, group: group, processes: processes,
                                     skipGroupUDP: skipGroupUDP, directTargets: directTargets)
        self.skipGroupUDP = skipGroupUDP
        self.directTargets = directTargets
        (self.domains, self.group, self.processes, cached) = (domains, group, processes, result)
        return result
    }
}
