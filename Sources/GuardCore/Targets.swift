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
        let runtime = (path as NSString).lastPathComponent
        if ["node", "bun"].contains(runtime) {
            guard !settings.nodeScriptMarkers.isEmpty, table.owner(pid) == user else { return false }
            return isClaudeScript(table.arguments(pid) ?? [], markers: settings.nodeScriptMarkers, runtime: runtime)
        }
        return patterns.contains { globMatches($0, path) } && table.owner(pid) == user
    }
}

/// Parse only the interpreter options before the entry point. An unknown
/// option may consume the next argument, so never guess that it is a script.
func isClaudeScript(_ arguments: [String], markers: [String], runtime: String = "node") -> Bool {
    let values: Set<String> = ["-r", "--require", "--import", "--loader", "--experimental-loader",
        "-C", "--conditions", "--env-file", "--env-file-if-exists", "--icu-data-dir", "--openssl-config",
        "--redirect-warnings", "--diagnostic-dir", "--title", "--max-old-space-size"]
    let switches: Set<String> = ["--no-warnings", "--trace-warnings", "--trace-deprecation", "--no-deprecation",
        "--enable-source-maps", "--preserve-symlinks", "--preserve-symlinks-main", "--experimental-modules",
        "--inspect", "--inspect-brk", "--watch", "--expose-gc", "--no-addons", "--use-openssl-ca",
        "--use-system-ca", "--use-bundled-ca"]
    var args = arguments.dropFirst()
    var bunRun = false
    while let option = args.first {
        if option == "--" { args = args.dropFirst(); break }
        if runtime == "bun", option == "run", !bunRun { bunRun = true; args = args.dropFirst(); continue }
        guard option.hasPrefix("-") else { break }
        args = args.dropFirst()
        if values.contains(option) || (runtime == "bun" && ["--preload", "--cwd", "--config"].contains(option)) {
            guard !args.isEmpty else { return false }
            args = args.dropFirst()
        } else if switches.contains(option) || (runtime == "bun" && option == "--bun") {
            continue
        } else if let equal = option.firstIndex(of: "="),
                  values.contains(String(option[..<equal])) || switches.contains(String(option[..<equal])) {
            continue
        } else {
            // Includes stdin, eval/print and test modes, including combined short flags.
            return false
        }
    }
    guard let script = args.first, !script.isEmpty else { return false }
    let resolved = script.hasPrefix("/") ? URL(fileURLWithPath: script).resolvingSymlinksInPath().path : script
    return markers.contains { marker in
        [script, resolved].contains { path in
            path == marker || path.hasSuffix(marker.hasPrefix("/") ? marker : "/" + marker)
        }
    }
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

    func cancelPending() { pending.removeAll() }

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
            cli: findClaudeCLI(settings.cli).compactMap { pid in
                // Confirm the target after capturing its identity, before signalling a possibly reused PID.
                guard let identity = CoreIdentity(pid: pid), identity.startSeconds != nil,
                      findClaudeCLI(settings.cli, table: ProcessTable(list: { [pid] })) == [pid] else { return nil }
                return CLIProcess(identity: identity)
            })
    }

    var summary: String {
        var parts: [String] = []
        if !desktop.isEmpty { parts.append(" Claude Desktop ") }
        if !cli.isEmpty { parts.append(" \(cli.count) 个 Claude Code 进程") }
        return parts.joined(separator: "和")
    }
}
