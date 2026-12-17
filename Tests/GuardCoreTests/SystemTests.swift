import Foundation
import Testing
@testable import GuardCore

@Suite struct ProcessTests {
    @Test func clashMonitor() throws {
        let clash = "/Applications/Clash Verge.app/Contents/MacOS/clash-verge"
        var paths: [pid_t: String] = [42: clash, 43: "/some/helper/clash-verge"]
        var listed: [pid_t] = [43, 42]
        let monitor = ApplicationProcessMonitor(expectedPaths: [clash], pathForPID: { paths[$0] }, listPIDs: { listed })
        #expect(monitor.isRunning() && monitor.processIdentifier == 42)
        listed = []
        #expect(monitor.isRunning(), "A transient empty list must not defeat a live cached PID")
        paths[42] = "/some/other/program"
        #expect(!monitor.isRunning() && monitor.processIdentifier == nil, "PID reuse must not count as Clash")
        paths[44] = clash
        listed = [43, 44]
        #expect(monitor.isRunning() && monitor.processIdentifier == 44)
        paths[44] = nil
        #expect(!monitor.isRunning())
        #expect(!ApplicationProcessMonitor(expectedPaths: []).isRunning())
        let own = try #require(executablePath(for: getpid()))
        #expect(ApplicationProcessMonitor(expectedPaths: [own]).isRunning())
        #expect(executablePath(for: -1) == nil)
    }

    @Test func findsOnlyTheUsersClaudeCode() {
        let home = NSHomeDirectory()
        let paths: [pid_t: String] = [
            10: home + "/.local/share/claude/versions/2.1.0", 11: "/opt/homebrew/bin/claude",
            12: home + "/Library/Application Support/Claude/claude-code/2.1.0/claude.app/Contents/MacOS/claude",
            20: "/opt/homebrew/Cellar/node/24/bin/node", 21: "/opt/homebrew/Cellar/node/24/bin/node", 22: "/opt/homebrew/Cellar/node/24/bin/node",
            30: "/usr/bin/vim", 31: home + "/projects/claude-notes/server", 40: "/opt/homebrew/bin/claude"
        ]
        let script = "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js"
        let arguments: [pid_t: [String]] = [20: ["node", "--no-warnings", script, "-p"], 21: ["node", "server.js", script], 22: ["node"]]
        let table = ProcessTable(list: { Array(paths.keys) }, path: { paths[$0] }, owner: { $0 == 40 ? 0 : 501 }, arguments: { arguments[$0] })
        #expect(Set(findClaudeCLI(TargetSettings.CLI(), table: table, user: 501)) == [10, 11, 12, 20])
        var off = TargetSettings.CLI()
        off.enabled = false
        #expect(findClaudeCLI(off, table: table, user: 501).isEmpty)
    }

    @Test func listsTheUsersProcesses() throws {
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["30"]
        try child.run()
        defer { child.terminate() }
        let listed = userProcessIDs()
        #expect(listed.contains(getpid()) && listed.contains(child.processIdentifier) && !listed.contains(1))
        #expect(kernelExecutablePath(child.processIdentifier) == "/bin/sleep" && kernelExecutablePath(-1) == nil)
        #expect(Set(listed).count == listed.count && listed.allSatisfy { $0 > 0 })
    }

    @Test func argumentsStopBeforeTheEnvironment() throws {
        let bytes: [UInt8] = [2, 0, 0, 0] + Array("/bin/x\0\0\0x\0two\0SECRET=1\0".utf8)
        #expect(parseProcessArguments(bytes) == ["x", "two"])
        #expect(parseProcessArguments([9, 0, 0, 0] + Array("/bin/x\0x\0".utf8)) == nil)
        #expect(parseProcessArguments([1, 0]) == nil)
        #expect(try #require(processArguments(getpid())).isEmpty == false)
        #expect(processOwner(getpid()) == getuid())
    }

    /// Real signals, sent only to child processes that this test starts.
    @Test(arguments: [false, true]) func terminatesWithEscalation(ignoresTerm: Bool) throws {
        let child = Process(), ready = Pipe()
        child.executableURL = URL(fileURLWithPath: "/bin/sh")
        child.arguments = ["-c", (ignoresTerm ? "trap '' TERM; " : "") + "echo ready; while :; do /bin/sleep 0.1; done"]
        child.standardOutput = ready
        try child.run()
        defer { if child.isRunning { kill(child.processIdentifier, SIGKILL) } }
        _ = ready.fileHandleForReading.availableData
        let identity = try #require(CoreIdentity(pid: child.processIdentifier))
        var lines: [String] = []
        let terminator = CLITerminator { lines.append($0) }
        terminator.terminate([CLIProcess(identity: identity)], reason: "test", grace: 3, now: 0)
        terminator.terminate([CLIProcess(identity: identity)], reason: "test", grace: 3, now: 1)
        #expect(lines.count == 1, "Repeated checks must not restart the grace period")
        usleep(400_000)
        #expect(child.isRunning == ignoresTerm)
        terminator.escalate(now: 2.9)
        #expect(lines.count == 1)
        terminator.escalate(now: 3)
        child.waitUntilExit()
        #expect(child.terminationStatus == (ignoresTerm ? SIGKILL : SIGTERM))
        #expect(terminator.isIdle)
    }
}

@Suite struct OutputTests {
    private func temporaryDirectory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("claude-guard-test-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    @Test func rotatesAndKeepsTheConfiguredNumber() throws {
        let directory = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        var limits = LogSettings()
        limits.maxBytes = 400
        limits.keepFiles = 3
        let path = directory.appendingPathComponent("guard.log").path
        for part in 0..<2 {
            let logger = GuardLogger(path: path, limits: limits)
            for line in 0..<40 { logger.write("part=\(part) line=\(line) " + String(repeating: "x", count: 40)) }
        }
        let names = try FileManager.default.contentsOfDirectory(atPath: directory.path).sorted()
        #expect(names == ["guard.log", "guard.log.1", "guard.log.2", "guard.log.3"])
        for name in names {
            let attributes = try FileManager.default.attributesOfItem(atPath: directory.appendingPathComponent(name).path)
            #expect((attributes[.size] as? Int ?? 0) <= 400)
            #expect(attributes[.posixPermissions] as? Int == 0o600)
        }
        let last = try String(contentsOfFile: path, encoding: .utf8)
        #expect(last.contains("part=1 line=39"))
        #expect(last.range(of: "^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d([+-]\\d\\d:\\d\\d|Z) ", options: .regularExpression) != nil)
    }

    @Test func neverFollowsALinkAtTheLogPath() throws {
        let directory = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let victim = directory.appendingPathComponent("victim"), path = directory.appendingPathComponent("guard.log")
        try Data().write(to: victim)
        try FileManager.default.createSymbolicLink(at: path, withDestinationURL: victim)
        GuardLogger(path: path.path).write("message")
        #expect(try Data(contentsOf: victim).isEmpty)
    }

    @Test func notificationTextIsNeverScriptSource() {
        let message = "\" & (do shell script \"x\") & \""
        let arguments = Notifier.arguments(message)
        #expect(arguments.filter { $0.contains("do shell script") } == [message])
        #expect(arguments[arguments.count - 2] == message && arguments.last == "Claude-Guard")
    }

    @Test func reloadKeepsTheOldConfigurationWhenInvalid() throws {
        let directory = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let path = directory.appendingPathComponent("settings.json")
        var valid = Settings()
        valid.pinnedProxy = PinnedProxy(port: 17897, group: "G", allowedNodes: ["N"])
        valid.action.countdownSeconds = 20
        try JSONEncoder().encode(valid).write(to: path)
        var notices: [String] = []
        let delivered = DispatchSemaphore(value: 0)
        let daemon = GuardDaemon(settings: try Settings.load(path: path.path), configPath: path.path, dryRun: false,
                                 logger: GuardLogger(path: directory.appendingPathComponent("guard.log").path),
                                 notifier: Notifier { notices.append($0); delivered.signal() })
        valid.action.countdownSeconds = -1
        try JSONEncoder().encode(valid).write(to: path)
        #expect(!daemon.reload())
        #expect(daemon.settings.action.countdownSeconds == 20)
        #expect(delivered.wait(timeout: .now() + 5) == .success && notices.count == 1)
    }

    @Test func selfTestPasses() { #expect(SelfTest.run()) }
}
