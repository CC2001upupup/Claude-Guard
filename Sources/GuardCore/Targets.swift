import AppKit
import Darwin
import Foundation

struct CLIProcess: Equatable {
    let identity: CoreIdentity
    var pid: pid_t { identity.pid }
}

struct ProcessTable {
    var list: () -> [pid_t] = allProcessIDs
    var path: (pid_t) -> String? = executablePath
    var owner: (pid_t) -> uid_t? = processOwner
    var arguments: (pid_t) -> [String]? = processArguments
}

/// Finds Claude Code processes that belong to the current user.
func findClaudeCLI(_ settings: TargetSettings.CLI, table: ProcessTable = ProcessTable(), user: uid_t = getuid()) -> [pid_t] {
    guard settings.enabled else { return [] }
    let patterns = settings.pathPatterns.map(expandHome)
    return table.list().filter { pid in
        guard pid > 1, pid != getpid(), let path = table.path(pid) else { return false }
        let matched: Bool
        if patterns.contains(where: { globMatches($0, path) }) {
            matched = true
        } else if !settings.nodeScriptMarkers.isEmpty, ["node", "bun"].contains((path as NSString).lastPathComponent) {
            matched = isClaudeScript(table.arguments(pid) ?? [], markers: settings.nodeScriptMarkers)
        } else {
            matched = false
        }
        return matched && table.owner(pid) == user
    }
}

/// Only the script path counts. A later argument that merely mentions the
/// package (an editor or a grep run through node) must not match.
func isClaudeScript(_ arguments: [String], markers: [String]) -> Bool {
    guard let script = arguments.dropFirst().first(where: { !$0.hasPrefix("-") }) else { return false }
    // npm's `claude` command is a link, which argv keeps unresolved.
    let resolved = script.hasPrefix("/") ? URL(fileURLWithPath: script).resolvingSymlinksInPath().path : script
    return markers.contains { script.contains($0) || resolved.contains($0) }
}

/// SIGTERM first, then SIGKILL for whatever is still the same process.
final class CLITerminator {
    private struct Pending {
        let identity: CoreIdentity
        let killAt: Double
    }
    private var pending: [pid_t: Pending] = [:]
    private let log: (String) -> Void

    init(log: @escaping (String) -> Void) { self.log = log }

    func terminate(_ processes: [CLIProcess], reason: String, grace: Double, now: Double) {
        for process in processes where pending[process.pid]?.identity != process.identity {
            // The PID may have been reused since it was listed.
            guard process.identity.isSameProcess() == true else { continue }
            let sent = kill(process.pid, SIGTERM) == 0
            log("CLI SIGTERM pid=\(process.pid) sent=\(sent) reason=\(reason)")
            if sent { pending[process.pid] = Pending(identity: process.identity, killAt: now + grace) }
        }
    }

    /// Call regularly. Follows through even if protection recovers meanwhile.
    func escalate(now: Double) {
        for (pid, item) in pending {
            guard item.identity.isSameProcess() == true else {
                pending[pid] = nil
                continue
            }
            guard now >= item.killAt else { continue }
            log("CLI SIGKILL pid=\(pid) sent=\(kill(pid, SIGKILL) == 0)")
            pending[pid] = nil
        }
    }

    var isIdle: Bool { pending.isEmpty }
}

/// Everything that may be stopped right now.
struct RunningTargets {
    var desktop: [NSRunningApplication] = []
    var cli: [CLIProcess] = []
    var isEmpty: Bool { desktop.isEmpty && cli.isEmpty }
    var pids: Set<pid_t> { Set(desktop.map(\.processIdentifier) + cli.map(\.pid)) }
    var executablePaths: [String] {
        Array(Set(desktop.compactMap { $0.executableURL?.path } + cli.map(\.identity.path))).sorted()
    }

    static func scan(_ settings: TargetSettings) -> RunningTargets {
        RunningTargets(
            desktop: settings.desktop.enabled ? NSRunningApplication.runningApplications(withBundleIdentifier: claudeID) : [],
            cli: findClaudeCLI(settings.cli).compactMap { CoreIdentity(pid: $0) }.map(CLIProcess.init))
    }

    var summary: String {
        var parts: [String] = []
        if !desktop.isEmpty { parts.append(" Claude Desktop ") }
        if !cli.isEmpty { parts.append(" \(cli.count) 个 Claude Code 进程") }
        return parts.joined(separator: "和")
    }
}
