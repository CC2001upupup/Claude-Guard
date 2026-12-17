import Darwin
import Foundation
import Testing
@testable import GuardCore

@Suite struct CoreExitTests {
    private func elapsed(_ settings: Settings, coreExited: Bool) -> (Snapshot, Double) {
        let started = uptimeSeconds()
        let sample = Inspector().checkedSnapshot(settings: settings, clashRunning: true, processes: noProcesses,
                                                 checkPin: true, coreExited: coreExited)
        return (sample, uptimeSeconds() - started)
    }

    @Test func onlyADeadCoreWithoutASuccessorSkipsTheRetry() throws {
        var settings = Settings()
        settings.socketPath = "/tmp/claude-guard-\(UUID().uuidString.prefix(8)).sock"
        let (gone, fast) = elapsed(settings, coreExited: true)
        #expect(!gone.coreAvailable && gone.controllerRefused && fast < 0.15)
        #expect(elapsed(settings, coreExited: false).1 >= 0.2)

        // A socket that accepts may belong to a new core that is still starting.
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        defer { close(fd); unlink(settings.socketPath) }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: Array(settings.socketPath.utf8)) }
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        try #require(bound == 0 && listen(fd, 8) == 0)
        let (silent, slow) = elapsed(settings, coreExited: true)
        #expect(!silent.coreAvailable && !silent.controllerRefused && slow > 0.9)
    }
}

/// Driven by Tests/Integration/mihomo.py with an isolated Unix socket and no
/// TUN. One test process answers many requests, so that evidence can persist
/// between checks exactly as it does in the daemon.
@Suite(.enabled(if: ProcessInfo.processInfo.environment["TEST_MIHOMO_SOCKET"] != nil))
struct MihomoTests {
    @Test func serveSnapshots() throws {
        let env = ProcessInfo.processInfo.environment
        var settings = Settings()
        settings.socketPath = try #require(env["TEST_MIHOMO_SOCKET"])
        settings.connectivity.enabled = false
        settings.policy = .either
        let port = try #require(env["TEST_MIHOMO_PORT"].flatMap(Int.init))
        settings.pinnedProxy = PinnedProxy(port: port, group: group, allowedNodes: ["primary", "backup"])
        let directory = URL(fileURLWithPath: try #require(env["TEST_MIHOMO_DIRECTORY"]))
        var inspector = Inspector(), state = LocalCoreCheck()
        for step in 0..<10_000 {
            let request = directory.appendingPathComponent("request-\(step).json")
            let deadline = uptimeSeconds() + 60
            while !FileManager.default.fileExists(atPath: request.path) {
                try #require(uptimeSeconds() < deadline, "The driver stopped")
                usleep(10_000)
            }
            let options = try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: request)) as? [String: Bool])
            if options["stop"] == true { return }
            if options["fresh"] == true { (inspector, state) = (Inspector(), LocalCoreCheck()) }
            let processes = ClaudeProcessProfile.make(targets: settings.targets, includeBrowsers: options["daemon"] != true)
            var sample = inspector.checkedSnapshot(settings: settings, clashRunning: true, processes: processes, checkPin: true)
            // Exercise the TUN policy in the decision layer without changing system networking.
            sample.tun = true
            let decision = state.decision(for: sample, policy: .tun, now: Double(step), verified: nil, evidence: .inconclusive)
            let pin = try #require(settings.pinnedProxy)
            let reply: [String: Any] = [
                "coreAvailable": sample.coreAvailable, "decision": decision.rawValue, "pinnedCheck": sample.pinnedCheck,
                "immediate": decision.shouldTerminate && (sample.directHazard || decision.isImmediate),
                "detail": sample.verificationDetail ?? "", "warning": sample.warning ?? "",
                "port": pinnedPortStatus(sample, pin: pin), "system": systemPathStatus(sample, settings: settings)
            ]
            try JSONSerialization.data(withJSONObject: reply).write(to: directory.appendingPathComponent("reply-\(step).json"), options: .atomic)
        }
    }
}
