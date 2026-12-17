import Foundation

let pinnedInboundName = "claude-pinned-local"

/// What is known about the dedicated listener's outbound. Guard never opens a
/// connection of its own to find out: a wrongly bound port could carry it to a
/// remote node. Only connections that clients make anyway count as evidence.
enum ListenerCheck: String {
    /// A client connection used the listener's direct binding to the group.
    case verified
    /// Every static check passed, but no connection has proved the binding yet.
    case awaiting = "awaiting-connection"
    case mismatch
    case direct
    /// Not checked in this poll, or a static check failed first.
    case unavailable

    /// Name used in the detailed status, where "verified" alone would overstate it.
    var statusName: String { self == .verified ? "verified-by-connection" : rawValue }
}

/// One row of `/connections` that entered through the dedicated port. Only the
/// routing fields are kept, never the destination.
struct PinnedConnection {
    var start: Date?
    var inboundIP = "127.0.0.1"
    var inboundName = pinnedInboundName
    var specialProxy = ""
    var specialRules = ""
    var rule = ""
    var chains: [String] = []

    /// nil for rows of other inbounds.
    init?(row: [String: Any], port: Int) {
        guard let metadata = row["metadata"] as? [String: Any],
              metadata["inboundPort"] as? String == String(port) else { return nil }
        func text(_ key: String) -> String { metadata[key] as? String ?? "" }
        start = (row["start"] as? String).flatMap(parseTimestamp)
        inboundIP = text("inboundIP")
        inboundName = text("inboundName")
        specialProxy = text("specialProxy")
        specialRules = text("specialRules")
        rule = row["rule"] as? String ?? ""
        chains = row["chains"] as? [String] ?? []
    }

    var isDirect: Bool {
        ["DIRECT", "COMPATIBLE"].contains(specialProxy) || chains.contains("DIRECT") || chains.contains("COMPATIBLE")
    }

    /// The listener's `proxy` field selected the group. A rule, a sub-rule or
    /// GLOBAL that happens to reach the same group leaves these fields different.
    func isBound(to group: String) -> Bool {
        inboundIP == "127.0.0.1" && inboundName == pinnedInboundName && specialProxy == group &&
            specialRules.isEmpty && rule.isEmpty && chains.contains(group)
    }
}

/// Mihomo writes RFC 3339 with up to nine fractional digits, which
/// ISO8601DateFormatter does not accept on every supported macOS version.
func parseTimestamp(_ value: String) -> Date? {
    var base = value, fraction = 0.0
    if let range = value.range(of: "\\.[0-9]+", options: .regularExpression) {
        fraction = Double("0" + value[range]) ?? 0
        base.removeSubrange(range)
    }
    return ISO8601DateFormatter().date(from: base)?.addingTimeInterval(fraction)
}

/// Everything readable whose change means that the configuration was reloaded.
/// The controller does not expose listeners, so a reload that alters only the
/// listener goes unnoticed until the next connection.
struct ConfigurationFingerprint: Equatable {
    var mode: String
    var config: NSDictionary
    var groupType: String
    var members: [String]
    var rulesRevision: Int
}

/// Remembers the binding evidence between polls.
struct BindingTracker {
    struct Evidence: Equatable {
        var observedAt: Date
        var selection: String
    }
    struct Finding: Equatable {
        var check: ListenerCheck
        var detail: String? = nil
        /// Kept while the node is offline or REJECT is selected.
        var evidence: Evidence? = nil
    }
    private struct Violation {
        var check: ListenerCheck
        var detail: String
        var start: Date
        var seenAt: Date
    }

    private var pin: PinnedProxy?
    private var core: CoreIdentity?
    private var fingerprint: ConfigurationFingerprint?
    private var selection: String?
    private var firstSeen: Date?
    private var lastSeen: Date?
    private var reloadedAt: Date?
    /// A selection change happened after `changedAfter` and before `changedBefore`.
    private var changedAfter: Date?
    private var changedBefore: Date?
    private var exitPending = false
    private(set) var evidence: Evidence?
    private var violation: Violation?

    /// Call when the mode leaves `rule` or the group cannot be read: whatever
    /// follows is a new configuration and needs new evidence.
    mutating func forgetConfiguration() { fingerprint = nil }

    /// - Parameters:
    ///   - connections: rows read *before* `selection`, so that a switch between
    ///     the two requests can never look like a wrong exit.
    ///   - holdSeconds: short wrong connections can vanish between polls, so the
    ///     finding must outlast the countdown. It still ends: after a repair no
    ///     connection can exist until the user may open Claude again.
    mutating func observe(pin: PinnedProxy, core: CoreIdentity, fingerprint: ConfigurationFingerprint, selection: String,
                          offline: Bool, connections: [PinnedConnection], holdSeconds: Double, now: Date) -> Finding {
        if self.pin != pin || self.core != core {
            self = BindingTracker()
            (self.pin, self.core, self.fingerprint, self.selection, firstSeen) = (pin, core, fingerprint, selection, now)
        }
        if self.fingerprint != fingerprint {
            self.fingerprint = fingerprint
            reloadedAt = now
            evidence = nil
            violation = nil
        }
        if self.selection != selection {
            self.selection = selection
            (changedAfter, changedBefore) = (lastSeen, now)
            // The binding itself does not depend on the selection, but a new
            // node has not been seen as the actual exit yet.
            exitPending = selection != "REJECT"
        }
        lastSeen = now

        let history = reloadedAt ?? firstSeen ?? now
        for connection in connections {
            let start = connection.start ?? .distantPast
            func violate(_ check: ListenerCheck, _ detail: String) {
                evidence = nil
                if violation?.check == .direct && check != .direct && violation?.seenAt == now { return }
                violation = Violation(check: check, detail: detail, start: start, seenAt: now)
            }
            if connection.isDirect {
                // However old it is, it is sending traffic directly right now.
                violate(.direct, "listener:direct-connection")
                continue
            }
            guard connection.isBound(to: pin.group) else {
                // Survivors of an earlier configuration prove nothing about this one.
                if let reloadedAt, start < reloadedAt { continue }
                violate(.mismatch, "listener:not-bound-to-group")
                continue
            }
            let exit = connection.chains.first ?? ""
            if exit == selection {
                if let reloadedAt, start < reloadedAt { continue }
                if let changedAfter, start < changedAfter { continue }
                if let violation, violation.seenAt == now || start <= violation.start { continue }
                violation = nil
                exitPending = false
                evidence = Evidence(observedAt: now, selection: selection)
            } else if exit != "REJECT" && !pin.allowedNodes.contains(exit) {
                violate(.mismatch, "listener:exit-not-allowed")
            } else if fingerprint.groupType == GroupType.selector.rawValue, start >= max(history, changedBefore ?? history) {
                // An automatic group may switch twice between polls; a manual one will not.
                violate(.mismatch, "listener:exit-differs-from-selection")
            }
        }
        if let violation {
            if now.timeIntervalSince(violation.seenAt) < holdSeconds {
                return Finding(check: violation.check, detail: violation.detail)
            }
            self.violation = nil
        }
        guard let evidence else { return Finding(check: .awaiting, detail: "listener:no-connection-observed") }
        if exitPending && !offline { return Finding(check: .awaiting, detail: "listener:no-connection-since-selection-change") }
        return Finding(check: .verified, evidence: evidence)
    }
}

/// The rules that 2.0 previews used to bind the port. With them the binding
/// depends on rule mode, so the script and this Guard do not belong together.
func hasLegacyInboundRules(_ rules: [[String: Any]]) -> Bool {
    rules.contains { rule in
        (rule["extra"] as? [String: Any])?["disabled"] as? Bool != true &&
            (rule["type"] as? String == "InName" && rule["payload"] as? String == pinnedInboundName ||
             (rule["payload"] as? String ?? "").contains("(InName,\(pinnedInboundName))"))
    }
}
