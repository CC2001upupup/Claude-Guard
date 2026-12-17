import Foundation

/// Decides what to do about a decision. Pure state: the caller supplies time.
struct ActionPlanner {
    enum Step: Equatable {
        case none
        /// Tell the user that the targets quit in this many seconds.
        case warn(seconds: Int)
        case waiting
        case terminate
        /// alert-only mode: tell the user, leave the targets alone.
        case alert
        case recovered
    }

    private var mode: ActionMode?
    private var hazardSince: Double?
    private var announced = false
    private var lastAlertAt: Double?
    /// Stays set until protection is verified again, so reopening Claude during
    /// the same failure does not buy another countdown.
    private(set) var expired = false

    /// - Parameter verified: this poll's checks settle the previous incident.
    mutating func next(decision: Decision, immediate: Bool, verified: Bool, hasTargets: Bool,
                       settings: ActionSettings, now: Double) -> Step {
        if mode != settings.mode {
            self = ActionPlanner()
            mode = settings.mode
        }
        if !decision.shouldTerminate {
            // Still rechecking is not a recovery; a running countdown goes on.
            if decision.isRechecking {
                guard hazardSince != nil, settings.mode == .enforce else { return .none }
                return countdown(immediate: false, hasTargets: hasTargets, settings: settings, now: now)
            }
            hazardSince = nil
            lastAlertAt = nil
            if verified { expired = false }
            let wasAnnounced = announced
            announced = false
            return wasAnnounced ? .recovered : .none
        }
        if settings.mode == .alertOnly {
            guard hasTargets, lastAlertAt.map({ now - $0 >= settings.reminderSeconds }) ?? true else { return .none }
            lastAlertAt = now
            announced = true
            return .alert
        }
        return countdown(immediate: immediate, hasTargets: hasTargets, settings: settings, now: now)
    }

    private mutating func countdown(immediate: Bool, hasTargets: Bool, settings: ActionSettings, now: Double) -> Step {
        guard hasTargets else {
            // The targets are gone, so there is nothing left to cancel.
            announced = false
            return .none
        }
        let began = hazardSince ?? now
        hazardSince = began
        if immediate || expired || now - began >= settings.countdownSeconds {
            expired = true
            announced = false
            return .terminate
        }
        if announced { return .waiting }
        announced = true
        return .warn(seconds: Int((settings.countdownSeconds - (now - began)).rounded(.up)))
    }
}
