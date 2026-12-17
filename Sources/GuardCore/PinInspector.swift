import Foundation

func pinnedMembers(_ pin: PinnedProxy, group: [String: Any]) -> [String]? {
    guard let type = (group["type"] as? String).flatMap(GroupType.init(rawValue:)), pin.allowedGroupTypes.contains(type),
          let names = group["all"] as? [String], let selected = group["now"] as? String,
          names.contains(selected), Set(names).count == names.count,
          names.allSatisfy({ $0 == "REJECT" || pin.allowedNodes.contains($0) }) else { return nil }
    // A manual group must default to blocking if its saved choice disappears. Automatic groups choose by
    // themselves, so it is enough that every member is an allowed node.
    if type == .selector && names.first != "REJECT" { return nil }
    return names
}

func verifiedSelection(_ pin: PinnedProxy, proxies: [String: [String: Any]]) -> String? {
    guard let group = proxies[pin.group], let names = pinnedMembers(pin, group: group),
          let selected = group["now"] as? String else { return nil }
    for name in names {
        guard let leaf = proxies[name], let type = leaf["type"] as? String, leaf["all"] == nil else { return nil }
        if name == "REJECT" {
            guard type == "Reject" else { return nil }
            continue
        }
        guard pin.allowedNodeTypes.contains(type),
              pin.allowDialerProxy || (leaf["dialer-proxy"] as? String ?? "").isEmpty else { return nil }
    }
    return selected
}

/// Follows group selections to a leaf; true if that leaf sends traffic directly.
func leadsToDirect(_ name: String?, proxies: [String: [String: Any]]) -> Bool {
    // Mihomo connects directly when no rule matches.
    guard var current = name else { return true }
    for _ in 0..<12 {
        if current == "DIRECT" { return true }
        guard let proxy = proxies[current] else { return false }
        if ["Direct", "Compatible"].contains(proxy["type"] as? String ?? "") { return true }
        guard let next = proxy["now"] as? String, !next.isEmpty else { return false }
        current = next
    }
    return false
}

// If the full table is unavailable, obtain the selector and every allowed member
// from the live controller. Never replace a successful but unsafe table.
func individualProxies(_ pin: PinnedProxy, socketPath: String, peer: CoreIdentity,
                       detail: inout String?) -> [String: [String: Any]]? {
    let deadline = uptimeSeconds() + 0.8
    func lookup(_ name: String, _ detail: inout String?) -> [String: Any]? {
        let remaining = deadline - uptimeSeconds()
        guard remaining > 0 else {
            detail = "individual-proxies:timeout"
            return nil
        }
        let path = "/proxies/" + encodedSegment(name)
        guard let item = readFromCore(path, socketPath: socketPath, peer: peer,
                                      timeout: remaining, detail: &detail), item["name"] as? String == name else {
            detail = "individual-proxies:unavailable"
            return nil
        }
        return item
    }
    guard let group = lookup(pin.group, &detail) else { return nil }
    var results = [pin.group: group]
    // A malformed or disallowed selector fails the normal security check.
    guard let names = pinnedMembers(pin, group: group) else { return results }
    for name in names {
        guard let member = lookup(name, &detail) else { return nil }
        results[name] = member
    }
    guard let final = lookup(pin.group, &detail) else { return nil }
    // An explicit unsafe selection wins even if it appeared during the lookup.
    guard let finalNames = pinnedMembers(pin, group: final) else { return [pin.group: final] }
    guard Set(finalNames) == Set(names),
          final["now"] as? String == group["now"] as? String else {
        detail = "individual-proxies:selection-changed"
        return nil
    }
    return results
}

/// Owns the caches shared by successive checks. Use from one queue at a time.
final class Inspector {
    let listeners: ListenerCache
    private let verdicts = RuleVerdictCache()
    private var binding = BindingTracker()

    init(listeners: ListenerCache = ListenerCache()) { self.listeners = listeners }

    func inspectPin(_ pin: PinnedProxy, settings: Settings, processes: ClaudeProcessProfile, config: [String: Any],
                    sample: inout Snapshot, retry: Bool) -> Decision? {
        let socketPath = settings.resolvedSocketPath
        guard sample.proxyMode == "rule" else {
            // Global mode ignores every rule, so nothing holds Claude Desktop to
            // the group. Only the dedicated listener does not depend on the mode.
            binding.forgetConfiguration()
            sample.verificationDetail = "/configs:mode-\(sample.proxyMode)"
            sample.directHazard = true
            return .pinRules
        }
        guard let peer = sample.coreIdentity else {
            sample.verificationDetail = "core-identity:unavailable"
            return .pinUnverified
        }
        // Collect independent failures. A missing listener or invalid selector
        // must never turn a confirmed direct route into a countdown.
        var issue: Decision?
        var reason: String?
        var immediate = false
        func record(_ problem: Decision, _ detail: String?, direct: Bool = false) {
            if issue == nil || (issue == .pinUnverified && problem != .pinUnverified) || (direct && !immediate) {
                issue = problem
                reason = detail
                immediate = direct
            }
        }
        let owned = listeners.owns(port: pin.port, core: peer, now: uptimeSeconds(),
                                   interval: settings.thresholds.listenerRecheckSeconds, force: retry)
        if owned == nil { record(.pinUnverified, "listener-table:unavailable") }
        if owned == false { record(.pinPort, "listener:missing-or-wrong-owner") }
        // Read before the selection; see BindingTracker.observe.
        var connectionIssue: String?
        let connections = readFromCore("/connections", socketPath: socketPath, peer: peer, timeout: 0.7, detail: &connectionIssue)
            .map { connectionRows($0).compactMap { PinnedConnection(row: $0, port: pin.port) } }
        if connections == nil { record(.pinUnverified, connectionIssue ?? "/connections:invalid-response") }
        if connections?.contains(where: \.isDirect) == true {
            sample.listenerCheck = .direct
            record(.pinBinding, "listener:direct-connection", direct: true)
        }
        let groups = readFromCore("/proxies", socketPath: socketPath, peer: peer, timeout: 0.7,
                                  detail: &sample.verificationDetail)
        var tableData = groups?["proxies"] as? [String: [String: Any]]
        if groups != nil && tableData == nil { sample.verificationDetail = "/proxies:invalid-response" }
        if tableData == nil && retry {
            let original = sample.verificationDetail
            var extra: String?
            tableData = individualProxies(pin, socketPath: socketPath, peer: peer, detail: &extra)
            sample.usedIndividualLookups = tableData != nil
            sample.verificationDetail = extra.map { (original ?? "/proxies") + " " + $0 }
        }
        let proxies = tableData ?? [:]
        if tableData == nil {
            record(.pinUnverified, sample.verificationDetail)
        } else if let selected = verifiedSelection(pin, proxies: proxies) {
            sample.pinnedSelection = selected
            if selected == "REJECT" { sample.offlineReason = "selector-reject" }
            else if proxies[selected]?["alive"] as? Bool == false { sample.offlineReason = "node-reported-offline" }
        } else {
            record(.pinGroup, "selector:invalid-members-or-selection", direct: leadsToDirect(pin.group, proxies: proxies))
        }
        let groupUDP = proxies[pin.group]?["udp"] as? Bool
        let nodeUDP = sample.pinnedSelection.flatMap { proxies[$0]?["udp"] as? Bool }
        let skipGroupUDP = groupUDP == false || nodeUDP == false
        if !skipGroupUDP && (groupUDP == nil || nodeUDP == nil) {
            record(.pinUnverified, "selector:missing-udp-capability")
        }
        var ruleIssue: String?
        let response = readFromCore("/rules", socketPath: socketPath, peer: peer,
                                    timeout: retry ? 1.6 : 0.7, detail: &ruleIssue)
        if let rules = response?["rules"] as? [[String: Any]] {
            var directTargets: Set<String> = ["DIRECT"]
            for name in proxies.keys where leadsToDirect(name, proxies: proxies) { directTargets.insert(name) }
            switch verdicts.verdict(rules, domains: settings.protectedDomains, group: pin.group, processes: processes,
                                    skipGroupUDP: skipGroupUDP, directTargets: directTargets) {
            case .pinned: break
            case .misrouted(let target, let detail):
                record(.pinRules, detail, direct: leadsToDirect(target, proxies: proxies))
                if skipGroupUDP && detail.hasSuffix(" udp") { sample.warning = "udp-bypasses-pinned-group" }
            case .unverifiable(let detail):
                record(.pinUnverified, "opaque-" + detail)
            }
            if let connections, let selection = sample.pinnedSelection {
                let fingerprint = ConfigurationFingerprint(
                    mode: sample.proxyMode, config: config as NSDictionary,
                    groupType: proxies[pin.group]?["type"] as? String ?? "",
                    members: proxies[pin.group]?["all"] as? [String] ?? [], rulesRevision: verdicts.revision)
                let finding = binding.observe(pin: pin, core: peer, fingerprint: fingerprint, selection: selection,
                                              offline: sample.offlineReason != nil, connections: connections,
                                              holdSeconds: max(30, settings.action.countdownSeconds + 10), now: Date())
                sample.bindingDetail = finding.detail
                sample.bindingEvidence = finding.evidence
                if owned == true || finding.check == .direct || finding.check == .mismatch { sample.listenerCheck = finding.check }
                switch finding.check {
                case .direct: record(.pinBinding, finding.detail, direct: true)
                case .mismatch: record(.pinBinding, finding.detail)
                case .awaiting where hasLegacyInboundRules(rules):
                    sample.listenerCheck = .mismatch
                    record(.pinBinding, "listener:outdated-clash-script")
                case .verified, .awaiting, .unavailable: break
                }
            } else {
                binding.forgetConfiguration()
            }
        } else {
            record(.pinUnverified, ruleIssue ?? "/rules:invalid-response")
        }
        sample.directHazard = immediate
        sample.verificationDetail = reason
        return issue
    }

    func snapshot(settings: Settings, clashRunning running: Bool, processes: ClaudeProcessProfile,
                      checkPin: Bool = true, retry: Bool = false) -> Snapshot {
        var coreIdentity: CoreIdentity?
        var detail: String?
        var refused = false
        guard running, let config = readControl("/configs", socketPath: settings.resolvedSocketPath, detail: &detail,
                                              timeout: retry ? 1.6 : 0.7, recordPeer: {
            coreIdentity = CoreIdentity(pid: $0)
        }, recordRefusal: { refused = true }) else {
            return Snapshot(clashRunning: running, coreAvailable: false, directMode: false, systemProxy: false, tun: false,
                            coreIdentity: coreIdentity, verificationDetail: detail, controllerRefused: refused)
        }
        guard let mode = config["mode"] as? String, !mode.isEmpty else {
            return Snapshot(clashRunning: true, coreAvailable: false, directMode: false, systemProxy: false, tun: false,
                            coreIdentity: coreIdentity, verificationDetail: "/configs:missing-mode")
        }
        let device = configuredTUNDevice(config)
        let interfaceUp = device.flatMap(tunInterfaceIsUp)
        if settings.policy == .tun && mode.lowercased() != "direct" {
            let tun = config["tun"] as? [String: Any]
            let explicitlyOff = tun?["enable"] as? Bool == false || tun?["auto-route"] as? Bool == false
            if !explicitlyOff && interfaceUp == nil {
                return Snapshot(clashRunning: true, coreAvailable: false, directMode: false, systemProxy: false, tun: false,
                                coreIdentity: coreIdentity, verificationDetail: device == nil ? "/configs:missing-tun-data" : "tun-interface:unreadable")
            }
        }
        var sample = Snapshot(clashRunning: true, coreAvailable: true,
                        directMode: mode.lowercased() == "direct",
                        systemProxy: clashSystemProxy(config), tun: interfaceUp == true, proxy: proxyEndpoint(config),
                        proxyMode: mode.lowercased(), tunDevice: device, coreIdentity: coreIdentity)
        if sample.directMode { binding.forgetConfiguration() }
        if checkPin, let pin = settings.pinnedProxy, !sample.directMode, settings.policy != .tun || sample.tun {
            let issue = inspectPin(pin, settings: settings, processes: processes, config: config, sample: &sample, retry: retry)
            sample.pinnedIssue = issue
            if issue == nil, sample.listenerCheck == .verified {
                sample.proxy = ProxyEndpoint(scheme: "http", port: pin.port)
            }
        }
        return sample
    }

    // The runtime and --status must use the same fallback. The first snapshot is
    // discarded on a retry, so every accepted check has current, consistent data.
    /// - Parameter coreExited: the kernel confirmed that the watched core is gone.
    func checkedSnapshot(settings: Settings, clashRunning: Bool, processes: ClaudeProcessProfile, checkPin: Bool,
                         coreExited: Bool = false) -> Snapshot {
        let first = snapshot(settings: settings, clashRunning: clashRunning, processes: processes, checkPin: checkPin)
        guard first.clashRunning, !first.directMode, !first.directHazard, !first.coreAvailable || first.pinnedIssue != nil else {
            return first
        }
        // A dead core without a successor will not answer 200 ms later either.
        // If the socket still accepts, a new core may be taking over: retry.
        if coreExited && first.controllerRefused { return first }
        usleep(200_000)
        let second = snapshot(settings: settings, clashRunning: clashRunning, processes: processes, checkPin: checkPin, retry: true)
        if let issue = first.pinnedIssue, issue != .pinUnverified,
           !second.coreAvailable || second.pinnedIssue == .pinUnverified {
            return first
        }
        return second
    }
}
