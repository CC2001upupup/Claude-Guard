import Foundation
import Testing
@testable import GuardCore

/// Driven by Tests/Integration/mihomo.py with an isolated Unix socket and no TUN.
@Suite(.enabled(if: ProcessInfo.processInfo.environment["TEST_MIHOMO_SOCKET"] != nil))
struct MihomoTests {
    @Test func liveSnapshot() throws {
        let env = ProcessInfo.processInfo.environment
        var settings = Settings()
        settings.socketPath = try #require(env["TEST_MIHOMO_SOCKET"])
        settings.connectivity.enabled = false
        settings.policy = .either
        let port = try #require(env["TEST_MIHOMO_PORT"].flatMap(Int.init))
        settings.pinnedProxy = PinnedProxy(port: port, group: group, allowedNodes: ["primary", "backup"])
        let processes = ClaudeProcessProfile.make(targets: settings.targets, includeBrowsers: env["TEST_MIHOMO_DAEMON"] != "1")
        var sample = Inspector().checkedSnapshot(settings: settings, clashRunning: true, processes: processes, checkPin: true)
        try #require(sample.coreAvailable)
        // Exercise the TUN policy in the decision layer without changing system networking.
        sample.tun = true
        var state = LocalCoreCheck()
        let decision = state.decision(for: sample, policy: .tun, now: 0, verified: nil, evidence: .inconclusive)
        let detail = sample.verificationDetail ?? "none"
        #expect(decision.rawValue == env["TEST_MIHOMO_DECISION"], "Unexpected decision, detail=\(detail)")
        let immediate = sample.directHazard || decision.isImmediate
        #expect(immediate == (env["TEST_MIHOMO_DIRECT"] == "1"), "Unexpected urgency, detail=\(detail)")
        if decision == .healthy || decision == .offline {
            #expect(sample.listenerCheck == .verified && sample.pinnedIssue == nil && sample.warning == nil)
            #expect(sample.pinnedCheck == "ok")
        } else {
            #expect(sample.pinnedCheck != "ok")
        }
    }
}
