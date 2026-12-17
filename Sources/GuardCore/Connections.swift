import AppKit
import Foundation

struct ClaudeConnection {
    var id: String
    var download: Int64
    var chains: [String]
}
struct ClaudeConnections {
    var entries: [ClaudeConnection]
    var nodes: Set<String> { Set(entries.compactMap { $0.chains.first }) }
}
/// Executable path patterns whose connections count as Claude's own traffic.
func claudePathPatterns(_ targets: TargetSettings) -> [String] {
    var patterns = ["/Applications/Claude.app/*"]
    if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: claudeID) {
        patterns.append(url.resolvingSymlinksInPath().path + "/*")
    }
    return Array(Set(patterns + targets.cli.pathPatterns.map(expandHome)))
}

struct ConnectionSample {
    /// nil when a Claude connection lacks process attribution: that cannot
    /// establish that Claude is idle.
    var claude: ClaudeConnections?
    /// Application names of browsers connected to protected domains.
    var browsers: Set<String>
    var browserPaths = Set<String>()
    var unsafeBrowsers = Set<String>()
}

func parseConnections(_ rows: [[String: Any]], domains: [String], claudePatterns: [String], browserPatterns: [String],
                      pin: PinnedProxy? = nil) -> ConnectionSample {
    var entries: [ClaudeConnection]? = []
    var browsers = Set<String>(), browserPaths = Set<String>(), unsafeBrowsers = Set<String>()
    for row in rows {
        guard let metadata = row["metadata"] as? [String: Any] else { continue }
        let hosts = [metadata["host"], metadata["sniffHost"]].compactMap { $0 as? String }
        guard hosts.contains(where: { isProtectedHost($0, domains: domains) }) else { continue }
        guard let process = metadata["processPath"] as? String, !process.isEmpty else {
            entries = nil
            continue
        }
        if claudePatterns.contains(where: { globMatches($0, process) }) {
            guard let id = row["id"] as? String, let bytes = row["download"] as? NSNumber, bytes.int64Value >= 0 else {
                entries = nil
                continue
            }
            entries?.append(ClaudeConnection(id: id, download: bytes.int64Value, chains: row["chains"] as? [String] ?? []))
        } else if browserPatterns.contains(where: { globMatches($0, process) }) {
            let name = applicationName(process)
            browsers.insert(name)
            browserPaths.insert(process)
            let chain = row["chains"] as? [String] ?? []
            if let leaf = chain.first, RuleMatcher.blockedTargets.contains(leaf) { continue }
            guard let pin, let leaf = chain.first, pin.allowedNodes.contains(leaf), chain.contains(pin.group),
                  !chain.contains("DIRECT"), !chain.contains("COMPATIBLE") else {
                unsafeBrowsers.insert(name)
                continue
            }
        }
    }
    return ConnectionSample(claude: entries.map(ClaudeConnections.init), browsers: browsers,
                            browserPaths: browserPaths, unsafeBrowsers: unsafeBrowsers)
}

func applicationName(_ path: String) -> String {
    if path.contains("com.apple.WebKit.Networking") { return "Safari" }
    let component = path.split(separator: "/").first { $0.hasSuffix(".app") }
    return component.map { String($0.dropLast(4)) } ?? (path as NSString).lastPathComponent
}

/// Mihomo encodes an empty list as null.
func connectionRows(_ json: [String: Any]) -> [[String: Any]] { json["connections"] as? [[String: Any]] ?? [] }

func readConnections(settings: Settings, claudePatterns: [String]) -> ConnectionSample? {
    guard let json = coreJSON(socketPath: settings.resolvedSocketPath, path: "/connections") else { return nil }
    let rows = connectionRows(json)
    return parseConnections(rows, domains: settings.protectedDomains, claudePatterns: claudePatterns,
                            browserPatterns: settings.targets.browsers.enabled ? settings.targets.browsers.pathPatterns : [],
                            pin: settings.pinnedProxy)
}
struct ClaudeTrafficTracker {
    private var previous: [String: Int64] = [:]
    private(set) var lastSampleAt: Double?
    private(set) var lastReceiveAt: Double?
    private(set) var nodes = Set<String>()

    mutating func observe(_ sample: ClaudeConnections?, now: Double) {
        guard let sample else { return }
        var current: [String: Int64] = [:]
        for entry in sample.entries {
            if let old = previous[entry.id], entry.download > old {
                lastReceiveAt = now
            } else if lastSampleAt != nil, previous[entry.id] == nil, entry.download > 0 {
                lastReceiveAt = now
            }
            current[entry.id] = entry.download
        }
        previous = current
        nodes = sample.nodes
        lastSampleAt = now
    }
    func receivedRecently(now: Double, grace: Double) -> Bool {
        guard let time = lastReceiveAt else { return false }
        return now >= time && now - time <= grace
    }
    func isFresh(now: Double) -> Bool {
        guard let time = lastSampleAt else { return false }
        return now >= time && now - time <= 3
    }
}

