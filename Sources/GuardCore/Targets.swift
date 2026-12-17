import AppKit
import Darwin
import Foundation

struct CLIProcess: Equatable {
    let identity: CoreIdentity
    var pid: pid_t { identity.pid }
}

struct ProcessTable {
    var list: () -> [pid_t] = userProcessIDs
    // No signal-0 check here: `owner` already limits the result to this user.
    var path: (pid_t) -> String? = kernelExecutablePath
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

/// Interpreter options whose value is the next argument. Anything else that
/// starts with `--` is a switch or carries its value after `=`.
private let nodeValueOptions: Set<String> = [
    "-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions",
    "--env-file", "--env-file-if-exists", "--icu-data-dir", "--openssl-config", "--title",
    "--redirect-warnings", "--disable-warning", "--unhandled-rejections", "--trace-event-categories",
    "--trace-event-file-pattern", "--diagnostic-dir", "--report-dir", "--report-directory", "--report-filename",
    "--report-signal", "--cpu-prof-dir", "--cpu-prof-name", "--cpu-prof-interval", "--heap-prof-dir",
    "--heap-prof-name", "--heap-prof-interval", "--heapsnapshot-signal", "--heapsnapshot-near-heap-limit",
    "--input-type", "--experimental-default-type", "--experimental-config-file", "--dns-result-order",
    "--inspect-port", "--debug-port", "--inspect-publish-uid", "--localstorage-file", "--max-http-header-size",
    "--network-family-autoselection-attempt-timeout", "--secure-heap", "--secure-heap-min", "--tls-cipher-list",
    "--tls-keylog", "--use-largepages", "--v8-pool-size", "--watch-path", "--watch-kill-signal",
    "--allow-fs-read", "--allow-fs-write", "--disable-proto", "--max-old-space-size"
]
/// Not `-c, --config <PATH>?`: its value is optional, so Bun only accepts it
/// after `=` and runs the next argument.
private let bunValueOptions: Set<String> = [
    "-r", "--preload", "--require", "--import", "--cwd", "--env-file", "--conditions", "--port",
    "-d", "--define", "--drop", "-l", "--loader", "--main-fields", "--extension-order", "--tsconfig-override",
    "--title", "--install", "--shell", "--max-http-header-size", "--dns-result-order", "--unhandled-rejections",
    "--user-agent", "--jsx-factory", "--jsx-fragment", "--jsx-import-source", "--jsx-runtime", "-F", "--filter",
    "--elide-lines", "--fetch-preconnect", "-u", "--origin", "--feature", "--console-depth", "--stack-trace-limit",
    "--disable-warning", "--redirect-warnings", "--breakpoint-resolve", "--watch-kill-signal",
    "--cpu-prof-dir", "--cpu-prof-name", "--cpu-prof-interval", "--heap-prof-dir", "--heap-prof-name",
    "--heap-prof-interval", "--trace-event-categories", "--trace-event-file-pattern", "--cron-title", "--cron-period"
]
/// Modes in which a following path is data, not a program that runs.
private let nonScriptModes: Set<String> = [
    "-", "-e", "--eval", "-p", "--print", "-pe", "-i", "--interactive", "-c", "--check", "-h", "--help",
    "-v", "--version", "--test", "--run", "--v8-options", "--prof-process", "--completion-bash",
    "--build-snapshot", "--build-snapshot-config", "--build-sea", "--experimental-sea-config", "--revision"
]

/// Parses the interpreter options before the entry point. An option that is not
/// listed must not hide Claude Code: every Node release adds new ones.
func isClaudeScript(_ arguments: [String], markers: [String], runtime: String = "node") -> Bool {
    let bun = runtime == "bun"
    let values = bun ? bunValueOptions : nodeValueOptions
    var args = arguments.dropFirst()
    var bunRun = false
    while let option = args.first {
        if option == "--" { args = args.dropFirst(); break }
        if bun, option == "run", !bunRun { bunRun = true; args = args.dropFirst(); continue }
        guard option.hasPrefix("-") else { break }
        args = args.dropFirst()
        let parts = option.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
        // Node accepts --max_old_space_size as well.
        let name = option.hasPrefix("--") ? parts[0].replacingOccurrences(of: "_", with: "-") : String(parts[0])
        // In Bun these two mean --config and automatic installation.
        let bunSwitch = bun && ["-b", "-c", "-i"].contains(name)
        if nonScriptModes.contains(name) && !bunSwitch { return false }
        if parts.count == 1 && values.contains(name) {
            guard !args.isEmpty else { return false }
            args = args.dropFirst()
        } else if !name.hasPrefix("--"), !values.contains(name), !bunSwitch {
            // Combined or unknown short flags, such as -pe, may carry inline code.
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
