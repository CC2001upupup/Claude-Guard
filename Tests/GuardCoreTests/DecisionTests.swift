import Foundation
import Testing
@testable import GuardCore

private let tunnel = "utun1024"
private let healthy = Snapshot(clashRunning: true, coreAvailable: true, directMode: false, systemProxy: true, tun: true, tunDevice: tunnel)
private let missingCore = Snapshot(clashRunning: true, coreAvailable: false, directMode: false, systemProxy: false, tun: false)
private let baseline = VerifiedTUN(device: tunnel, core: nil, routes: ["1.1.1.1", "9.9.9.9"])

@Suite struct DecisionTests {
    @Test(arguments: [Policy.system, .either, .tun])
    func stateTable(policy: Policy) {
        for bits in 0..<32 {
            let s = Snapshot(clashRunning: bits & 1 != 0, coreAvailable: bits & 2 != 0,
                             directMode: bits & 4 != 0, systemProxy: bits & 8 != 0, tun: bits & 16 != 0)
            let routed = policy == .system ? s.systemProxy : policy == .either ? s.systemProxy || s.tun : s.tun
            #expect((decide(s, policy: policy) == .healthy) == (s.clashRunning && s.coreAvailable && !s.directMode && routed))
        }
    }

    @Test func pinProblemsTerminate() {
        for issue in [Decision.pinRules, .pinGroup, .pinPort, .pinBinding] {
            var sample = healthy
            sample.pinnedIssue = issue
            #expect(decide(sample, policy: .tun) == issue && issue.shouldTerminate && !issue.isImmediate)
        }
        // The recheck window was already the grace period for an unknown state.
        for hazard in [Decision.clashClosed, .direct, .tunOff, .coreStopped, .pinUnverified] {
            #expect(hazard.shouldTerminate && hazard.isImmediate)
        }
    }

    @Test func verifiedOfflineWaitsButNeverHidesAFailure() {
        var waiting = healthy
        waiting.pinnedSelection = "main"
        waiting.offlineReason = "node-reported-offline"
        var state = LocalCoreCheck()
        func next(_ sample: Snapshot, _ time: Double) -> Decision {
            state.decision(for: sample, policy: .tun, now: time, verified: baseline, evidence: .active)
        }
        for time in [0.0, 30, 3600, 86400] { #expect(next(waiting, time) == .offline) }
        var ambiguous = waiting
        ambiguous.pinnedIssue = .pinUnverified
        #expect(next(ambiguous, 86401) == .pinChecking)
        #expect(next(ambiguous, 86405) == .pinChecking)
        #expect(next(ambiguous, 86431) == .pinUnverified)
        for issue in [Decision.pinGroup, .pinRules, .pinPort] {
            var unsafe = waiting
            unsafe.pinnedIssue = issue
            #expect(next(unsafe, 86432) == issue)
        }
        #expect(next(healthy, 86433) == .healthy)
    }

    @Test func awaitingIsNeitherProtectedNorAFailure() {
        var idle = healthy
        idle.pinnedSelection = "main"
        idle.listenerCheck = .awaiting
        for policy in [Policy.system, .either, .tun] { #expect(decide(idle, policy: policy) == .awaiting) }
        #expect(!Decision.awaiting.shouldTerminate && !Decision.awaiting.isImmediate && !Decision.awaiting.isRechecking)
        #expect(idle.pinnedCheck == "awaiting-connection" && !idle.pinVerified)
        var state = LocalCoreCheck(), planner = ActionPlanner()
        func next(_ sample: Snapshot, _ time: Double, _ evidence: TUNEvidence = .active) -> (Decision, ActionPlanner.Step) {
            let decision = state.decision(for: sample, policy: .tun, now: time, verified: sample.coreAvailable ? baseline : nil, evidence: evidence)
            return (decision, planner.next(decision: decision, immediate: decision.isImmediate, verified: sample.pinVerified,
                                           hasTargets: true, settings: ActionSettings(), now: time))
        }
        for time in [0.0, 60, 86400] { #expect(next(idle, time) == (.awaiting, .none)) }
        // REJECT or an offline node before any evidence is not a confirmed block.
        idle.offlineReason = "selector-reject"
        #expect(next(idle, 86401) == (.awaiting, .none))
        // Explicit problems still win.
        var broken = idle
        broken.tun = false
        #expect(decide(broken, policy: .tun) == .tunOff)
        broken = idle
        broken.pinnedIssue = .pinRules
        #expect(decide(broken, policy: .tun) == .pinRules)
        // A controller that stalls while idle is unknown, and unknown ends in quitting.
        #expect(next(missingCore, 86402) == (.coreChecking, .none))
        #expect(next(missingCore, 86446) == (.coreChecking, .none))
        #expect(next(missingCore, 86447) == (.coreStopped, .terminate))
    }

    @Test func unknownStateQuitsWithoutAnotherCountdown() {
        var uncertain = healthy
        uncertain.pinnedIssue = .pinUnverified
        var state = LocalCoreCheck(), planner = ActionPlanner()
        var steps: [Double: ActionPlanner.Step] = [:]
        for time in stride(from: 0.0, through: 30, by: 10) {
            let decision = state.decision(for: uncertain, policy: .tun, now: time, verified: baseline, evidence: .active)
            steps[time] = planner.next(decision: decision, immediate: decision.isImmediate, verified: false, hasTargets: true,
                                       settings: ActionSettings(), now: time)
        }
        #expect(steps == [0: .none, 10: .none, 20: .none, 30: .terminate])
    }

    @Test func pinRecheckWindow() {
        var uncertain = healthy
        uncertain.pinnedIssue = .pinUnverified
        var state = LocalCoreCheck()
        func next(_ sample: Snapshot, _ time: Double, _ evidence: TUNEvidence = .active) -> Decision {
            state.decision(for: sample, policy: .tun, now: time, verified: baseline, evidence: evidence)
        }
        #expect(next(healthy, 0) == .healthy)
        #expect(next(uncertain, 1) == .pinChecking)
        #expect(next(uncertain, 32) == .pinChecking, "Two polls are insufficient")
        #expect(next(healthy, 33) == .healthy && state.recheck.polls == 0)
        #expect(next(uncertain, 34) == .pinChecking)
        #expect(next(missingCore, 35) == .pinChecking)
        #expect(next(uncertain, 63.9) == .pinChecking)
        #expect(next(uncertain, 64) == .pinUnverified)
        #expect(next(uncertain, 68, .tunnelDown) == .tunOff)
        #expect(next(uncertain, 69, .coreDown) == .coreStopped)
        var off = uncertain
        off.tun = false
        #expect(next(off, 70) == .tunOff)
        off.directMode = true
        #expect(next(off, 71) == .direct)
        off.clashRunning = false
        #expect(next(off, 72) == .clashClosed)
    }

    @Test func thresholdsAreConfigurableAndReloadKeepsTheBaseline() {
        var thresholds = Thresholds()
        thresholds.recheckSeconds = 5
        thresholds.recheckPolls = 2
        thresholds.coreGraceSeconds = 10
        var state = LocalCoreCheck()
        _ = state.decision(for: healthy, policy: .tun, now: 0, verified: baseline, evidence: .active)
        state.update(thresholds: thresholds)
        #expect(state.baseline != nil)
        #expect(state.decision(for: missingCore, policy: .tun, now: 1, verified: nil, evidence: .inconclusive) == .coreChecking)
        #expect(state.decision(for: missingCore, policy: .tun, now: 11, verified: nil, evidence: .inconclusive) == .coreStopped)
        var uncertain = healthy
        uncertain.pinnedIssue = .pinUnverified
        #expect(state.decision(for: uncertain, policy: .tun, now: 20, verified: baseline, evidence: .active) == .pinChecking)
        #expect(state.decision(for: uncertain, policy: .tun, now: 25, verified: baseline, evidence: .active) == .pinUnverified)
    }

    @Test func stalledControllerNeedsSystemEvidence() {
        var state = LocalCoreCheck()
        func next(_ sample: Snapshot, _ time: Double, _ evidence: TUNEvidence, verified: VerifiedTUN? = nil) -> Decision {
            state.decision(for: sample, policy: .tun, now: time, verified: verified, evidence: evidence)
        }
        #expect(next(missingCore, 0, .inconclusive) == .coreStopped)
        #expect(next(healthy, 1, .inconclusive, verified: baseline) == .healthy)
        // A live process and route do not show where a stalled core sends traffic.
        for time in [2.0, 20, 46] { #expect(next(missingCore, time, .active) == .coreChecking) }
        #expect(next(missingCore, 46.5, .inconclusive) == .coreChecking)
        #expect(next(missingCore, 47, .active) == .coreStopped)
        _ = next(healthy, 3647, .inconclusive, verified: baseline)
        #expect(next(missingCore, 3648, .tunnelDown) == .tunOff)
        _ = next(healthy, 3649, .inconclusive, verified: baseline)
        #expect(next(missingCore, 3650, .coreDown) == .coreStopped)
    }
}

@Suite struct ActionPlannerTests {
    var planner = ActionPlanner()
    var action = ActionSettings(mode: .enforce)

    mutating func next(_ decision: Decision, _ now: Double, immediate: Bool? = nil, verified: Bool? = nil, targets: Bool = true) -> ActionPlanner.Step {
        planner.next(decision: decision, immediate: immediate ?? decision.isImmediate,
                     verified: verified ?? (decision == .healthy), hasTargets: targets, settings: action, now: now)
    }

    @Test mutating func countdownThenTerminate() {
        #expect(next(.pinRules, 0) == .warn(seconds: 10))
        #expect(next(.pinRules, 1) == .waiting)
        #expect(next(.pinPort, 9.9) == .waiting, "A different failure continues the same countdown")
        #expect(next(.pinRules, 10) == .terminate)
        #expect(next(.pinRules, 11) == .terminate)
    }

    @Test mutating func recoveryCancels() {
        #expect(next(.pinRules, 0) == .warn(seconds: 10))
        #expect(next(.healthy, 5) == .recovered)
        #expect(next(.healthy, 6) == .none)
        #expect(next(.pinRules, 20) == .warn(seconds: 10))
    }

    @Test mutating func recheckingIsNotRecovery() {
        #expect(next(.pinChecking, 0) == .none)
        #expect(next(.pinRules, 1) == .warn(seconds: 10))
        #expect(next(.pinChecking, 5) == .waiting)
        #expect(next(.pinChecking, 11) == .terminate)
    }

    @Test mutating func immediateHazardsSkipTheCountdown() {
        #expect(next(.tunOff, 0) == .terminate)
        #expect(next(.healthy, 1) == .none)
        #expect(next(.pinRules, 2) == .warn(seconds: 10))
        #expect(next(.pinRules, 3, immediate: true) == .terminate)
    }

    @Test mutating func reopeningDuringTheSameFailureGetsNoNewCountdown() {
        _ = next(.pinRules, 0)
        #expect(next(.pinRules, 10) == .terminate)
        // With Claude closed the pin is not checked, so "healthy" proves nothing.
        #expect(next(.healthy, 12, verified: false, targets: false) == .none)
        #expect(next(.pinRules, 60) == .terminate)
        #expect(next(.healthy, 61) == .none)
        #expect(next(.pinRules, 70) == .warn(seconds: 10))
    }

    @Test mutating func nothingHappensWithoutTargets() {
        #expect(next(.tunOff, 0, targets: false) == .none)
        #expect(next(.pinRules, 1, targets: false) == .none)
    }

    @Test mutating func alertOnlyNeverTerminates() {
        action.mode = .alertOnly
        #expect(next(.tunOff, 0) == .alert)
        for time in stride(from: 1.0, to: 60, by: 1) { #expect(next(.tunOff, time) == .none) }
        #expect(next(.tunOff, 60) == .alert)
        #expect(next(.pinChecking, 61) == .none)
        #expect(next(.healthy, 62) == .recovered)
    }
}
