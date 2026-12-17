import Foundation

struct ProxyEndpoint: Equatable {
    var scheme: String
    var port: Int
    var url: String { "\(scheme)://127.0.0.1:\(port)" }
}
func proxyEndpoint(_ config: [String: Any]) -> ProxyEndpoint? {
    for (key, scheme) in [("mixed-port", "http"), ("port", "http"), ("socks-port", "socks5h")] {
        if let port = config[key] as? Int, (1...65535).contains(port) {
            return ProxyEndpoint(scheme: scheme, port: port)
        }
    }
    return nil
}
struct Snapshot {
    var clashRunning: Bool
    var coreAvailable: Bool
    var directMode: Bool
    var systemProxy: Bool
    var tun: Bool
    var proxy: ProxyEndpoint? = nil
    var proxyMode: String = "rule"
    var tunDevice: String? = nil
    var coreIdentity: CoreIdentity? = nil
    var pinnedIssue: Decision? = nil
    var listenerCheck: ListenerCheck = .unavailable
    /// Why `listenerCheck` has its value.
    var bindingDetail: String? = nil
    var bindingEvidence: BindingTracker.Evidence? = nil
    var pinnedSelection: String? = nil
    var verificationDetail: String? = nil
    /// The controller socket is missing or refuses connections, as opposed to being slow.
    var controllerRefused = false
    var usedIndividualLookups = false
    var offlineReason: String? = nil
    /// Claude traffic is known to be able to leave directly right now.
    var directHazard = false
    /// Set when the pinned node cannot carry UDP and a later rule would take QUIC.
    var warning: String? = nil

    var pinVerified: Bool {
        pinnedIssue == nil && pinnedSelection != nil && listenerCheck == .verified && !directHazard && warning == nil
    }

    var pinnedCheck: String {
        if let pinnedIssue { return pinnedIssue.rawValue }
        if listenerCheck == .awaiting && pinnedSelection != nil { return ListenerCheck.awaiting.rawValue }
        return pinVerified ? "ok" : "not-verified"
    }
}

enum Decision: String {
    case healthy = "protected"
    case offline = "protected-offline"
    /// Every static check passed; no connection has proved the listener's binding yet.
    case awaiting = "configured-awaiting-connection"
    case clashClosed = "clash-not-running"
    case coreStopped = "proxy-core-unavailable"
    case coreChecking = "proxy-core-checking"
    case direct = "direct-mode"
    case systemOff = "clash-system-proxy-off"
    case allOff = "system-proxy-and-tun-off"
    case tunOff = "tun-off"
    case connectivityChecking = "proxy-connectivity-checking"
    case nodeUnavailable = "proxy-node-unreachable"
    case pinPort = "pinned-port-unavailable-or-wrong-owner"
    case pinBinding = "pinned-listener-binding-invalid"
    case pinGroup = "pinned-selector-invalid"
    case pinRules = "pinned-rules-invalid"
    case pinUnverified = "pinned-proxy-unverified"
    case pinChecking = "pinned-proxy-rechecking"

    var shouldTerminate: Bool {
        switch self {
        case .healthy, .offline, .awaiting, .connectivityChecking, .coreChecking, .pinChecking: return false
        default: return true
        }
    }

    /// No countdown: traffic may already be bypassing the proxy, or the state has
    /// stayed unknown for the whole recheck window, which was the grace period.
    var isImmediate: Bool {
        switch self {
        case .clashClosed, .direct, .tunOff, .allOff, .coreStopped, .pinUnverified: return true
        default: return false
        }
    }

    /// Not verified, but not evidence of recovery either.
    var isRechecking: Bool { self == .coreChecking || self == .pinChecking }

    var explanation: String {
        switch self {
        case .healthy: return "检查通过，最近一次专用入口连接已核验"
        case .offline: return "专用节点离线或已选 REJECT，保留进程等待恢复。绑定证据来自最近一次观察"
        case .awaiting: return "配置检查通过，专用入口待首次连接核验"
        case .clashClosed: return "Clash Verge 已退出"
        case .coreStopped: return "Mihomo 内核不可用，或控制接口持续无响应"
        case .coreChecking: return "Mihomo 控制接口无响应，正在复核"
        case .direct: return "Clash 处于直连模式"
        case .systemOff: return "系统代理未指向 Clash"
        case .allOff: return "系统代理和 TUN 都已关闭"
        case .tunOff: return "TUN 已关闭"
        case .connectivityChecking: return "正在确认节点连通性"
        case .nodeUnavailable: return "代理节点持续无法连通"
        case .pinPort: return "专用代理端口不可用，或被其他程序占用"
        case .pinBinding: return "专用入口的实际路由或入口规则不符，请核对 Clash 扩展脚本"
        case .pinGroup: return "专用策略组的成员或选择不符合要求"
        case .pinRules: return "Claude 流量的分流规则或实际出口不符合专用组要求"
        case .pinUnverified: return "持续无法核验专用代理"
        case .pinChecking: return "暂时无法核验专用代理，正在复核"
        }
    }
}

func decide(_ s: Snapshot, policy: Policy) -> Decision {
    if !s.clashRunning { return .clashClosed }
    if s.directMode { return .direct }
    // A failed secondary query must never hide an explicit TUN shutdown.
    if policy == .tun && s.coreAvailable && !s.tun { return .tunOff }
    if let problem = s.pinnedIssue { return problem }
    if !s.coreAvailable { return .coreStopped }
    // Nothing proves the binding yet, so this must never read as protected.
    let passed = s.listenerCheck == .awaiting ? Decision.awaiting : .healthy
    switch policy {
    case .system: return s.systemProxy ? passed : .systemOff
    case .either: return s.systemProxy || s.tun ? passed : .allOff
    case .tun: return s.tun ? passed : .tunOff
    }
}

// Only inconclusive readings enter this window. A full verification resets it.
// Count completed polls, not individual requests or the fast in-poll retry.
struct PinRecheck {
    var minimumSeconds = 30.0
    var minimumPolls = 3
    private(set) var since: Double?
    private(set) var polls = 0

    init(minimumSeconds: Double = 30, minimumPolls: Int = 3) {
        self.minimumSeconds = minimumSeconds
        self.minimumPolls = minimumPolls
    }

    mutating func next(now: Double) -> Decision {
        if since == nil { since = now }
        polls += 1
        let elapsed = now - (since ?? now)
        return polls >= minimumPolls && elapsed >= minimumSeconds ? .pinUnverified : .pinChecking
    }
}

struct LocalCoreCheck {
    private(set) var graceSeconds: Double
    private(set) var baseline: VerifiedTUN?
    private var inconclusiveSince: Double?
    private(set) var recheck: PinRecheck
    private var thresholds: Thresholds

    init(thresholds: Thresholds = Thresholds()) {
        self.thresholds = thresholds
        graceSeconds = thresholds.coreGraceSeconds
        recheck = PinRecheck(minimumSeconds: thresholds.recheckSeconds, minimumPolls: thresholds.recheckPolls)
    }

    /// Applies reloaded thresholds without losing the verified TUN baseline.
    mutating func update(thresholds: Thresholds) {
        guard thresholds != self.thresholds else { return }
        var replacement = LocalCoreCheck(thresholds: thresholds)
        replacement.baseline = baseline
        replacement.inconclusiveSince = inconclusiveSince
        self = replacement
    }

    mutating func decision(for sample: Snapshot, policy: Policy, now: Double,
                           verified: VerifiedTUN?, evidence: TUNEvidence) -> Decision {
        let raw = decide(sample, policy: policy)
        if policy == .tun, !sample.coreAvailable, raw == .pinPort, evidence == .tunnelDown || evidence == .coreDown {
            self = LocalCoreCheck(thresholds: thresholds)
            return evidence == .tunnelDown ? .tunOff : .coreStopped
        }
        // Changing from an incomplete pin check to a stalled /configs request
        // does not constitute a recovery or restart the recheck clock.
        if raw == .pinUnverified || (raw == .coreStopped && recheck.since != nil) {
            if evidence == .tunnelDown || evidence == .coreDown {
                self = LocalCoreCheck(thresholds: thresholds)
                return evidence == .tunnelDown ? .tunOff : .coreStopped
            }
            if baseline == nil { baseline = verified }
            return recheck.next(now: now)
        }
        recheck = LocalCoreCheck(thresholds: thresholds).recheck
        guard raw == .coreStopped && policy == .tun else {
            inconclusiveSince = nil
            baseline = raw == .healthy || raw == .awaiting ? verified : nil
            // Connectivity is a liveness signal, never a substitute for validation.
            // Do not carry an offline result into a later unverified poll.
            if raw == .healthy, policy == .tun, sample.pinnedSelection != nil, sample.offlineReason != nil {
                return .offline
            }
            return raw
        }
        guard baseline != nil else { return .coreStopped }
        switch evidence {
        case .tunnelDown, .coreDown:
            baseline = nil
            return evidence == .tunnelDown ? .tunOff : .coreStopped
        case .active, .inconclusive:
            // A live process and route do not show where a stalled core sends traffic.
            let began = inconclusiveSince ?? now
            inconclusiveSince = began
            return now - began < graceSeconds ? .coreChecking : .coreStopped
        }
    }
}

