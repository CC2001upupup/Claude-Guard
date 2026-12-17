import Foundation

enum ConnectivityEvidence { case reachable, confirmedFailure, inconclusive }
struct ConnectivityTracker {
    var failureThreshold: Int
    var minimumFailureSeconds: Double = 30
    private(set) var failures = 0
    private(set) var hasReachableResult = false
    private(set) var firstFailureAt: Double?
    private(set) var lastFailureAt: Double?

    var decision: Decision {
        if failures >= failureThreshold, let first = firstFailureAt, let last = lastFailureAt,
           last - first >= minimumFailureSeconds { return .nodeUnavailable }
        if failures > 0 { return .connectivityChecking }
        return hasReachableResult ? .healthy : .connectivityChecking
    }

    mutating func record(_ evidence: ConnectivityEvidence, now: Double) {
        switch evidence {
        case .reachable:
            hasReachableResult = true
            failures = 0
            firstFailureAt = nil
            lastFailureAt = nil
        case .confirmedFailure:
            if firstFailureAt == nil { firstFailureAt = now }
            lastFailureAt = now
            failures = min(failures + 1, failureThreshold)
        case .inconclusive:
            hasReachableResult = false
            failures = 0
            firstFailureAt = nil
            lastFailureAt = nil
        }
    }
}

func uptimeSeconds() -> Double { Double(DispatchTime.now().uptimeNanoseconds) / 1_000_000_000 }

struct ProbeOutcome {
    var host: String
    var exitCode: Int32
    var httpStatus: Int
    // An authenticated HTTPS response, including 403/404/429/5xx, proves
    // transport connectivity; it does not establish Claude service health.
    var reachable: Bool { exitCode == 0 && (100...599).contains(httpStatus) }
    var description: String { "\(host):curl=\(exitCode),http=\(httpStatus)" }
}
struct ProbeResult {
    var outcomes: [ProbeOutcome]
    var reachable: Bool { outcomes.contains { $0.reachable } }
    var description: String { outcomes.isEmpty ? "proxy-port-unavailable" : outcomes.map { $0.description }.joined(separator: ";") }
}

func probeConnectivity(endpoint: ProxyEndpoint?, options: ConnectivitySettings) -> ProbeResult {
    guard let endpoint else { return ProbeResult(outcomes: []) }
    // Explicit proxy + empty no-proxy list prevent direct fallback. --disable
    // must be the first argument so ~/.curlrc cannot alter these probes.
    // Each request is HEAD-only, verifies TLS, sends no cookies or credentials,
    // and has a hard transfer timeout. Start both before waiting on either.
    var running: [(Process, Pipe, String)] = []
    var outcomes: [ProbeOutcome] = []
    for url in options.urls {
        let process = Process()
        let output = Pipe()
        let host = URL(string: url)?.host ?? "invalid-url"
        process.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        process.arguments = ["--disable", "--silent", "--head", "--globoff", "--proto", "=https",
            "--proxy", endpoint.url, "--noproxy", "", "--connect-timeout", String(options.timeoutSeconds),
            "--max-time", String(options.timeoutSeconds), "--output", "/dev/null", "--write-out", "%{http_code}", "--url", url]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            running.append((process, output, host))
        } catch { outcomes.append(ProbeOutcome(host: host, exitCode: -1, httpStatus: 0)) }
    }
    for (process, output, host) in running {
        process.waitUntilExit()
        let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        outcomes.append(ProbeOutcome(host: host, exitCode: process.terminationStatus,
            httpStatus: Int(text.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0))
    }
    return ProbeResult(outcomes: outcomes)
}

enum NodeVerdict: String { case reachable, unreachable, unknown }
struct NodeAssessment {
    var verdict: NodeVerdict
    var nodes: [String]
    var detail: String
}
func encodedSegment(_ value: String) -> String {
    value.addingPercentEncoding(withAllowedCharacters: CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")) ?? ""
}
func resolveClaudeNodes(socketPath: String, connections: ClaudeConnections?, mode: String, hosts: [String]) -> [String]? {
    guard let proxies = coreJSON(socketPath: socketPath, path: "/proxies")?["proxies"] as? [String: [String: Any]] else { return nil }
    var roots = Set<String>()
    if let connections, !connections.entries.isEmpty {
        for entry in connections.entries {
            guard let first = entry.chains.first, let last = entry.chains.last else { return nil }
            roots.insert(first)
            roots.insert(last)
        }
    } else if mode == "global" {
        roots.insert("GLOBAL")
    } else {
        guard let rules = coreJSON(socketPath: socketPath, path: "/rules")?["rules"] as? [[String: Any]] else { return nil }
        let matcher = RuleMatcher(rules)
        for host in hosts {
            let target = matcher.certainTarget(for: host)
            guard let target else { return nil }
            roots.insert(target)
        }
    }
    func leaf(_ name: String, seen: Set<String>) -> String? {
        guard !seen.contains(name), seen.count < 12, let proxy = proxies[name],
              let type = proxy["type"] as? String else { return nil }
        let typeName = type.lowercased()
        if ["selector", "urltest", "fallback"].contains(typeName) {
            guard let now = proxy["now"] as? String else { return nil }
            return leaf(now, seen: seen.union([name]))
        }
        if ["direct", "reject", "rejectdrop", "pass", "compatible", "dns", "loadbalance", "relay"].contains(typeName) || proxy["all"] != nil {
            return nil
        }
        return name
    }
    var nodes = Set<String>()
    for root in roots {
        guard let node = leaf(root, seen: []) else { return nil }
        nodes.insert(node)
    }
    guard (1...4).contains(nodes.count) else { return nil }
    return nodes.sorted()
}
func nodeTestVerdict(_ reply: ControllerReply?) -> NodeVerdict {
    guard let reply, let json = reply.json else { return .unknown }
    if reply.status == 200, let delay = json["delay"] as? Int, delay > 0 { return .reachable }
    if [503, 504].contains(reply.status), json["message"] as? String != nil { return .unreachable }
    return .unknown
}
final class NodeResultBox {
    private let lock = NSLock()
    private var results: [NodeVerdict] = []
    func append(_ result: NodeVerdict) { lock.lock(); results.append(result); lock.unlock() }
    func snapshot() -> [NodeVerdict] { lock.lock(); defer { lock.unlock() }; return results }
}
func confirmClaudeNodes(settings: Settings, connections: ClaudeConnections?, mode: String) -> NodeAssessment {
    let hosts = settings.connectivity.urls.compactMap { URL(string: $0)?.host?.lowercased() }
    guard let nodes = resolveClaudeNodes(socketPath: settings.resolvedSocketPath, connections: connections, mode: mode, hosts: hosts) else {
        return NodeAssessment(verdict: .unknown, nodes: [], detail: "route-not-confirmed")
    }
    let group = DispatchGroup()
    let results = NodeResultBox()
    for node in nodes {
        for url in settings.connectivity.confirmationURLs {
            var components = URLComponents()
            components.queryItems = [URLQueryItem(name: "url", value: url),
                URLQueryItem(name: "timeout", value: String(Int(settings.connectivity.confirmationTimeoutSeconds * 1000))),
                URLQueryItem(name: "expected", value: "200-599")]
            let path = "/proxies/\(encodedSegment(node))/delay?\(components.percentEncodedQuery ?? "")"
            group.enter()
            DispatchQueue.global(qos: .utility).async {
                let reply = controllerRequest(socketPath: settings.resolvedSocketPath, path: path,
                    timeout: settings.connectivity.confirmationTimeoutSeconds + 1)
                results.append(nodeTestVerdict(reply))
                group.leave()
            }
        }
    }
    group.wait()
    guard resolveClaudeNodes(socketPath: settings.resolvedSocketPath, connections: connections, mode: mode, hosts: hosts) == nodes else {
        return NodeAssessment(verdict: .unknown, nodes: nodes, detail: "route-changed-during-confirmation")
    }
    let values = results.snapshot()
    let verdict: NodeVerdict = values.contains(.reachable) ? .reachable :
        (values.count == nodes.count * settings.connectivity.confirmationURLs.count && values.allSatisfy { $0 == .unreachable } ? .unreachable : .unknown)
    return NodeAssessment(verdict: verdict, nodes: nodes, detail: "nodes=\(nodes.count),checks=\(values.count),result=\(verdict.rawValue)")
}

