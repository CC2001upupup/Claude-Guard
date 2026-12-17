import AppKit
import Foundation
import SystemConfiguration

final class GuardDaemon {
    private(set) var settings: Settings
    let configPath: String?
    let dryRun: Bool
    let logger: GuardLogger
    let notifier: Notifier
    let inspector = Inspector()
    let clashMonitor = ApplicationProcessMonitor(expectedPaths: applicationExecutablePaths(bundleID: clashID))
    let worker = DispatchQueue(label: "local.claude-proxy-guard.status", qos: .utility)
    let probeWorker = DispatchQueue(label: "local.claude-proxy-guard.connectivity", qos: .utility)
    let trafficWorker = DispatchQueue(label: "local.claude-proxy-guard.claude-traffic", qos: .utility)
    var claudePatterns: [String]
    var localCore: LocalCoreCheck
    var planner = ActionPlanner()
    lazy var terminator = CLITerminator { [weak self] in self?.log($0) }
    var traffic = ClaudeTrafficTracker()
    var latestConnections: ClaudeConnections?
    var latestBrowsers = Set<String>()
    var browsersSeenAt = -Double.infinity
    var lastUnsafeBrowsers = Set<String>()
    var lastBrowserNoticeAt = -Double.infinity
    var trafficReading = false
    var lastTrafficPollAt = 0.0
    var assessedNodes: [String] = []
    var connectivity: ConnectivityTracker
    var probeReading = false
    var probeGeneration = 0
    var nextProbeAt: UInt64 = 0
    var currentProxy: ProxyEndpoint?
    var currentMode = "rule"
    var localDecision: Decision?
    var directHazard = false
    var reading = false
    var checkAgain = false
    var applicationGeneration = 0
    var lastVerificationDetail: String?
    var lastWarning: String?
    var usingIndividualLookups = false
    var currentPinVerified = false
    var protectionVerified = false
    var timer: Timer?
    var hangup: DispatchSourceSignal?
    private var watchedCore: CoreIdentity?
    private var coreExit: DispatchSourceProcess?
    private var refreshListener = true
    /// Set by the kernel's exit event; consumed by the next check.
    private var coreExited = false
    private var routes: RouteMonitor?
    private var lastBinding: String?
    /// A wrong binding was seen and no correct connection has followed.
    private var bindingIncident = false
    var configSignature: String?
    var store: SCDynamicStore?
    var observers: [NSObjectProtocol] = []
    var lastDecision: Decision?
    var lastTerminationNotice: (decision: Decision, at: Double)?
    var knownTargetPIDs = Set<pid_t>()
    private var lastScan: (targets: RunningTargets, at: Double)?

    init(settings: Settings, configPath: String?, dryRun: Bool, logger: GuardLogger, notifier: Notifier = Notifier()) {
        self.settings = settings
        self.configPath = configPath
        self.dryRun = dryRun
        self.logger = logger
        self.notifier = notifier
        claudePatterns = claudePathPatterns(settings.targets)
        localCore = LocalCoreCheck(thresholds: settings.thresholds)
        connectivity = ConnectivityTracker(failureThreshold: settings.connectivity.failureThreshold,
            minimumFailureSeconds: settings.connectivity.minimumFailureSeconds)
        configSignature = configPath.flatMap(Self.signature)
    }

    func log(_ message: String) { logger.write(message) }

    func notify(_ message: String) {
        guard settings.action.notifications else { return }
        if dryRun { log("DRY-RUN would notify: \(message)") } else { notifier.post(message) }
    }

    // MARK: Enforcement

    /// The scan that started this check is recent enough while nothing is going
    /// to be stopped. Warnings and terminations always use a new one.
    private func currentTargets(for decision: Decision, now: Double) -> RunningTargets {
        if !decision.shouldTerminate, !decision.isRechecking, let last = lastScan, now - last.at < 1 { return last.targets }
        return RunningTargets.scan(settings.targets)
    }

    func enforce(_ decision: Decision) {
        let now = uptimeSeconds()
        let targets = currentTargets(for: decision, now: now)
        let newlyOpened = !targets.pids.subtracting(knownTargetPIDs).isEmpty
        knownTargetPIDs = targets.pids
        if decision == .nodeUnavailable && newlyOpened {
            // Launch notifications can race the timer; a new PID must never
            // inherit a previous process's confirmed network outage.
            invalidateConnectivity()
            lastDecision = .connectivityChecking
            log("State=proxy-connectivity-checking reason=new-target-pid-requires-fresh-confirmation")
            return
        }
        lastDecision = decision
        warnAboutBrowsers(decision, now: now)
        let step = planner.next(decision: decision, immediate: decision.isImmediate || (directHazard && decision == localDecision),
                                verified: endsIncident(decision), hasTargets: !targets.isEmpty, settings: settings.action, now: now)
        switch step {
        case .none, .waiting: break
        case .warn(let seconds):
            log("Countdown started seconds=\(seconds) reason=\(decision.rawValue) targets=\(targets.pids.sorted())")
            notify("\(decision.explanation)。\(targets.summary)将在 \(seconds) 秒后退出，请保存工作；恢复保护会自动取消。")
        case .alert:
            log("Alert only reason=\(decision.rawValue) targets=\(targets.pids.sorted())")
            notify("\(decision.explanation)。当前为仅提醒模式，\(targets.summary)仍在运行，流量可能未受保护。")
        case .recovered:
            log("Protection recovered state=\(decision.rawValue)")
            let state = protectionVerified ? "检查已恢复通过" : "配置检查已恢复通过，专用入口待下次连接核验"
            notify(state + (settings.action.mode == .enforce ? "，已取消退出。" : "。"))
        case .terminate: terminate(targets, decision: decision, now: now)
        }
    }

    /// Waiting for a connection settles any earlier failure except a wrong
    /// binding. Otherwise someone who never uses the dedicated port would lose
    /// the countdown for good after one incident.
    func endsIncident(_ decision: Decision) -> Bool {
        if decision == .pinBinding { bindingIncident = true }
        if protectionVerified { bindingIncident = false }
        return protectionVerified || (decision == .awaiting && !bindingIncident)
    }

    private func terminate(_ targets: RunningTargets, decision: Decision, now: Double) {
        let reason = decision.rawValue
        if dryRun {
            log("DRY-RUN would quit targets=\(targets.pids.sorted()) reason=\(reason)")
            return
        }
        for app in targets.desktop {
            let pid = app.processIdentifier
            // An app that has just quit reports pid -1.
            if pid <= 0 || app.isTerminated { continue }
            log("Force quitting target pid=\(pid) reason=\(reason)")
            if !app.forceTerminate() && !app.isTerminated {
                log("Force quit request failed pid=\(pid); will retry on next check")
            }
        }
        terminator.terminate(targets.cli, reason: reason, grace: settings.action.cliKillGraceSeconds, now: now)
        // Retries run every second; one notification per incident is enough.
        if let last = lastTerminationNotice, last.decision == decision, now - last.at < 10 { return }
        lastTerminationNotice = (decision, now)
        notify("\(decision.explanation)。已退出\(targets.summary)。")
    }

    private func warnAboutBrowsers(_ decision: Decision, now: Double) {
        guard settings.targets.browsers.enabled, decision.shouldTerminate, !latestBrowsers.isEmpty,
              now - browsersSeenAt <= 60, now - lastBrowserNoticeAt >= settings.action.reminderSeconds else { return }
        lastBrowserNoticeAt = now
        let names = latestBrowsers.sorted().joined(separator: "、")
        log("Browser notice reason=\(decision.rawValue) browsers=\(latestBrowsers.count)")
        notify("\(decision.explanation)。\(names)正在访问 Claude 网站，Guard 不会关闭浏览器，请自行关闭相关页面。")
    }

    /// A browser's existing connection may still be direct after a rule reload.
    /// Keep this independent of the Desktop/CLI action planner.
    func observeBrowsers(_ sample: ConnectionSample, now: Double) {
        guard settings.targets.browsers.enabled else { return }
        latestBrowsers = sample.browsers
        browsersSeenAt = now
        let unsafe = sample.unsafeBrowsers
        let changed = unsafe != lastUnsafeBrowsers
        lastUnsafeBrowsers = unsafe
        guard !unsafe.isEmpty, changed || now - lastBrowserNoticeAt >= settings.action.reminderSeconds else { return }
        lastBrowserNoticeAt = now
        log("Browser notice reason=unverified-or-unpinned-chain browsers=\(unsafe.count)")
        let names = unsafe.sorted().joined(separator: "、")
        notify("\(names) 的 Claude 连接未能确认走专用组。请关闭相关页面并核查分流，Guard 不会关闭浏览器。")
    }

    // MARK: Configuration reload

    private static func signature(_ path: String) -> String? {
        var info = stat()
        guard stat(path, &info) == 0 else { return nil }
        return "\(info.st_ino):\(info.st_size):\(info.st_mtimespec.tv_sec).\(info.st_mtimespec.tv_nsec)"
    }

    func reloadIfChanged() {
        guard let configPath, let current = Self.signature(configPath), current != configSignature else { return }
        configSignature = current
        reload()
    }

    /// An invalid file never replaces a working configuration.
    @discardableResult
    func reload() -> Bool {
        guard let configPath else { return false }
        let updated: Settings
        do { updated = try Settings.load(path: configPath) } catch {
            log("Configuration rejected, keeping the previous one: \(error)")
            notify("settings.json 无效，继续使用原配置。\(error)")
            return false
        }
        let sourceChanged = updated.policy != settings.policy || updated.socketPath != settings.socketPath
        if settings.action.mode != updated.action.mode {
            planner = ActionPlanner()
            lastTerminationNotice = nil
        }
        if updated.action.mode == .alertOnly || !updated.targets.cli.enabled { terminator.cancelPending() }
        settings = updated
        lastScan = nil
        claudePatterns = claudePathPatterns(updated.targets)
        logger.update(limits: updated.log)
        if sourceChanged {
            watchCore(nil)
            localCore = LocalCoreCheck(thresholds: updated.thresholds)
        } else { localCore.update(thresholds: updated.thresholds) }
        refreshListener = true
        localDecision = nil
        currentPinVerified = false
        latestConnections = nil
        traffic = ClaudeTrafficTracker()
        latestBrowsers = []
        lastUnsafeBrowsers = []
        lastTrafficPollAt = 0
        protectionVerified = false
        applicationGeneration += 1
        invalidateConnectivity()
        log("Configuration reloaded mode=\(updated.action.mode.rawValue) policy=\(updated.policy.rawValue)")
        check()
        return true
    }

    // MARK: Connectivity

    func invalidateConnectivity() {
        probeGeneration += 1
        nextProbeAt = 0
        assessedNodes = []
        connectivity = ConnectivityTracker(failureThreshold: settings.connectivity.failureThreshold,
            minimumFailureSeconds: settings.connectivity.minimumFailureSeconds)
    }

    func networkDecision() -> Decision {
        let now = uptimeSeconds()
        if traffic.receivedRecently(now: now, grace: settings.connectivity.trafficGraceSeconds) { return .healthy }
        guard traffic.isFresh(now: now) else { return .connectivityChecking }
        let result = connectivity.decision
        if result == .nodeUnavailable && currentPinVerified { return .offline }
        return result
    }

    func pollTraffic() {
        guard settings.connectivity.enabled || settings.targets.browsers.enabled,
              !trafficReading, uptimeSeconds() - lastTrafficPollAt >= 0.75 else { return }
        trafficReading = true
        lastTrafficPollAt = uptimeSeconds()
        let settings = self.settings, patterns = claudePatterns, generation = applicationGeneration
        trafficWorker.async { [self] in
            let sample = readConnections(settings: settings, claudePatterns: patterns)
            DispatchQueue.main.async { [self] in
                trafficReading = false
                guard generation == applicationGeneration else { return }
                // A failed read keeps the last browsers: they matter most then.
                if let sample { observeBrowsers(sample, now: uptimeSeconds()) }
                guard self.settings.connectivity.enabled else { return }
                let oldNodes = traffic.nodes
                traffic.observe(sample?.claude, now: uptimeSeconds())
                latestConnections = sample?.claude
                if let claude = sample?.claude, !claude.nodes.isEmpty && claude.nodes != oldNodes { invalidateConnectivity() }
                if traffic.receivedRecently(now: uptimeSeconds(), grace: self.settings.connectivity.trafficGraceSeconds) {
                    if connectivity.failures > 0 { log("Connectivity failure cleared: Claude received data") }
                    connectivity.record(.reachable, now: uptimeSeconds())
                    if localDecision == .healthy { applyDecision(.healthy) }
                }
            }
        }
    }

    func applyDecision(_ decision: Decision) {
        if lastDecision != decision {
            log("State=\(decision.rawValue) listener=\(lastBinding ?? "not-checked") policy=\(settings.policy.rawValue) clashPID=\(clashMonitor.processIdentifier ?? 0)")
        }
        enforce(decision)
    }

    // MARK: Local checks

    func accept(_ sample: Snapshot, pinChecked: Bool, verified: VerifiedTUN?, evidence: TUNEvidence) {
        let now = uptimeSeconds()
        if sample.coreAvailable { watchCore(sample.coreIdentity) }
        let prior = localCore.recheck
        let base = localCore.decision(for: sample, policy: settings.policy, now: now,
                                      verified: verified, evidence: evidence)
        let safe = base == .healthy || base == .offline || base == .awaiting
        currentPinVerified = base == .healthy && settings.policy == .tun && sample.pinnedSelection != nil
        protectionVerified = safe && pinChecked && sample.pinVerified
        directHazard = sample.directHazard
        let listener = pinChecked ? sample.listenerCheck.statusName : "not-checked"
        if listener != lastBinding {
            lastBinding = listener
            log("Listener binding=\(listener)\(sample.bindingDetail.map { " detail=" + $0 } ?? "")")
        }
        if sample.usedIndividualLookups != usingIndividualLookups {
            usingIndividualLookups = sample.usedIndividualLookups
            log("Individual proxy lookup active=\(usingIndividualLookups) state=\(base.rawValue)")
        }
        if sample.warning != lastWarning {
            lastWarning = sample.warning
            if let warning = sample.warning {
                log("Warning \(warning)")
                notify("专用组无法承载 UDP，后续规则未能拦截流量。请恢复模板中的 UDP 拒绝规则。")
            }
        }
        if base == .offline && localDecision != .offline {
            // The controller cannot show a reload that only changed the listener.
            let seen = sample.bindingEvidence.map { timestamp($0.observedAt) } ?? "none"
            log("Offline wait reason=\(sample.offlineReason ?? "network") continuing-local-checks=true lastBindingEvidence=\(seen)")
        }
        if let detail = sample.verificationDetail {
            let window = localCore.recheck
            if detail != lastVerificationDetail || base != localDecision || window.polls.isMultiple(of: 5) && window.polls > 0 {
                let elapsed = Int(now - (window.since ?? now))
                log("Verification check=\(detail) state=\(base.rawValue) polls=\(window.polls) elapsed=\(elapsed)s")
            }
        } else if let started = prior.since {
            let outcome = safe && sample.pinnedSelection != nil ? "recovered" : "ended"
            log("Verification \(outcome) polls=\(prior.polls) elapsed=\(Int(now - started))s state=\(base.rawValue)")
        }
        lastVerificationDetail = sample.verificationDetail
        if base != localDecision || sample.proxy != currentProxy || sample.proxyMode != currentMode {
            invalidateConnectivity()
        }
        localDecision = base
        currentProxy = sample.proxy
        currentMode = sample.proxyMode
        guard base == .healthy && protectionVerified && settings.connectivity.enabled else {
            applyDecision(base)
            return
        }
        applyDecision(networkDecision())
        probeIfDue()
    }

    private func probeIfDue() {
        let settings = self.settings
        let interval = UInt64(settings.connectivity.intervalSeconds * 1_000_000_000)
        if traffic.receivedRecently(now: uptimeSeconds(), grace: settings.connectivity.trafficGraceSeconds) {
            nextProbeAt = DispatchTime.now().uptimeNanoseconds + interval
            return
        }
        guard !probeReading, DispatchTime.now().uptimeNanoseconds >= nextProbeAt else { return }
        probeReading = true
        let generation = probeGeneration
        let endpoint = currentProxy
        let connections = latestConnections
        let mode = currentMode
        nextProbeAt = DispatchTime.now().uptimeNanoseconds + interval
        probeWorker.async { [self] in
            let result = probeConnectivity(endpoint: endpoint, options: settings.connectivity)
            let assessment = result.reachable ? NodeAssessment(verdict: .reachable, nodes: [], detail: "website-reachable") :
                confirmClaudeNodes(settings: settings, connections: connections, mode: mode)
            DispatchQueue.main.async { [self] in
                probeReading = false
                guard generation == probeGeneration, localDecision == .healthy else {
                    check()
                    return
                }
                if !assessment.nodes.isEmpty && !assessedNodes.isEmpty && assessment.nodes != assessedNodes {
                    invalidateConnectivity()
                }
                assessedNodes = assessment.nodes
                let previousFailures = connectivity.failures
                let recentTraffic = traffic.receivedRecently(now: uptimeSeconds(), grace: settings.connectivity.trafficGraceSeconds)
                let evidence: ConnectivityEvidence
                if recentTraffic || result.reachable || assessment.verdict == .reachable { evidence = .reachable }
                else if assessment.verdict == .unreachable && traffic.isFresh(now: uptimeSeconds()) { evidence = .confirmedFailure }
                else { evidence = .inconclusive }
                connectivity.record(evidence, now: uptimeSeconds())
                if !result.reachable || previousFailures > 0 {
                    log("Connectivity website=\(result.reachable) node=\(assessment.verdict.rawValue) recentClaudeReceive=\(recentTraffic) failures=\(connectivity.failures)/\(settings.connectivity.failureThreshold) \(assessment.detail)")
                }
                applyDecision(networkDecision())
            }
        }
    }

    func check() {
        pollTraffic()
        guard !reading else { checkAgain = true; return }
        reading = true
        let settings = self.settings
        let running = clashMonitor.isRunning()
        let targets = RunningTargets.scan(settings.targets)
        lastScan = (targets, uptimeSeconds())
        // No polling of the pinned path while nothing needs it.
        let checkPin = !targets.isEmpty || (!latestBrowsers.isEmpty && uptimeSeconds() - browsersSeenAt <= 60)
        // Browser-only conflicts must never terminate unrelated Desktop/CLI work.
        let processes = ClaudeProcessProfile.make(targets: settings.targets, running: targets.executablePaths, includeBrowsers: false)
        let generation = applicationGeneration
        let baseline = localCore.baseline
        let force = refreshListener || !targets.pids.isSubset(of: knownTargetPIDs)
        refreshListener = false
        let exited = coreExited
        coreExited = false
        worker.async { [self] in
            if force { inspector.listeners.invalidate() }
            var s = inspector.checkedSnapshot(settings: settings, clashRunning: running, processes: processes, checkPin: checkPin,
                                              coreExited: exited)
            // A stalled controller must not mask a missing dedicated listener.
            if checkPin, s.clashRunning, let pin = settings.pinnedProxy,
               !s.coreAvailable || s.pinnedIssue == .pinUnverified,
               let peer = s.coreIdentity ?? baseline?.core,
               let owned = inspector.listeners.owns(port: pin.port, core: peer, now: uptimeSeconds(), interval: 0, force: true) {
                if !owned {
                    s.pinnedIssue = .pinPort
                } else if !s.coreAvailable && baseline == nil {
                    // Guard can restart while a live controller is too slow to reply.
                    s.pinnedIssue = .pinUnverified
                }
            }
            let sample = s
            let verified = settings.policy == .tun ? captureTUN(for: sample, reusing: baseline) : nil
            let needsEvidence = !sample.coreAvailable || sample.pinnedIssue == .pinUnverified
            let evidence = settings.policy == .tun && sample.clashRunning && needsEvidence
                ? inspectTUN(verified ?? baseline) : TUNEvidence.inconclusive
            DispatchQueue.main.async { [self] in
                reading = false
                // Ignore results captured before a launch/quit notification or a reload.
                if generation == applicationGeneration {
                    accept(sample, pinChecked: checkPin, verified: verified, evidence: evidence)
                }
                if checkAgain || generation != applicationGeneration {
                    checkAgain = false
                    check()
                }
            }
        }
    }

    // The kernel may restrict process events for a service-mode core. The
    // timer remains active regardless. Recheck a replacement before acting.
    private func watchCore(_ peer: CoreIdentity?) {
        guard watchedCore != peer else { return }
        coreExit?.cancel()
        coreExit = nil
        watchedCore = peer
        guard let peer else { return }
        let source = DispatchSource.makeProcessSource(identifier: peer.pid, eventMask: [.exit, .exec], queue: .main)
        source.setEventHandler { [weak self] in
            guard let self, self.watchedCore == peer, peer.isSameProcess() == false else { return }
            self.watchCore(nil)
            self.applicationGeneration += 1
            self.invalidateConnectivity()
            self.protectionVerified = false
            self.refreshListener = true
            self.coreExited = true
            self.check()
        }
        coreExit = source
        source.resume()
    }

    // MARK: Lifecycle

    func start() {
        let center = NSWorkspace.shared.notificationCenter
        for event in [NSWorkspace.didLaunchApplicationNotification, NSWorkspace.didTerminateApplicationNotification] {
            observers.append(center.addObserver(forName: event, object: nil, queue: .main) { [weak self] note in
                guard let self else { return }
                let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication
                if app?.bundleIdentifier == clashID {
                    self.applicationGeneration += 1
                    self.invalidateConnectivity()
                    if event == NSWorkspace.didTerminateApplicationNotification, !self.clashMonitor.isRunning() {
                        self.localCore = LocalCoreCheck(thresholds: self.settings.thresholds)
                        self.protectionVerified = false
                        self.log("Clash Verge quit event confirmed by kernel process check")
                        self.enforce(.clashClosed)
                    }
                }
                if app?.bundleIdentifier == claudeID {
                    // A reopened app must not be killed using a cached outage.
                    self.refreshListener = true
                    self.applicationGeneration += 1
                    self.localCore = LocalCoreCheck(thresholds: self.settings.thresholds)
                    self.lastVerificationDetail = nil
                    self.invalidateConnectivity()
                }
                self.check()
            })
        }
        observers.append(center.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            self?.refreshListener = true
            self?.invalidateConnectivity()
            self?.check()
        })
        var context = SCDynamicStoreContext(version: 0,
            info: Unmanaged.passUnretained(self).toOpaque(), retain: nil, release: nil, copyDescription: nil)
        store = SCDynamicStoreCreate(nil, "ClaudeProxyGuard" as CFString, { _, _, info in
            guard let info else { return }
            Unmanaged<GuardDaemon>.fromOpaque(info).takeUnretainedValue().check()
        }, &context)
        if let store {
            let keys = ["State:/Network/Global/Proxies", "State:/Network/Global/IPv4", "State:/Network/Global/IPv6"] as CFArray
            let patterns = ["State:/Network/Service/.*/Proxies", "State:/Network/Interface/.*/(Link|IPv4|IPv6)"] as CFArray
            if SCDynamicStoreSetNotificationKeys(store, keys, patterns),
               let source = SCDynamicStoreCreateRunLoopSource(nil, store, 0) {
                CFRunLoopAddSource(CFRunLoopGetMain(), source, .commonModes)
            }
        }
        let routes = RouteMonitor { [weak self] in self?.check() }
        if !routes.start() { log("Routing socket unavailable errno=\(errno); using the timer and SCDynamicStore") }
        self.routes = routes
        signal(SIGHUP, SIG_IGN)
        let hangup = DispatchSource.makeSignalSource(signal: SIGHUP, queue: .main)
        hangup.setEventHandler { [weak self] in self?.reload() }
        hangup.resume()
        self.hangup = hangup
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            guard let self else { return }
            self.reloadIfChanged()
            self.terminator.escalate(now: uptimeSeconds())
            self.check()
        }
        log("Started version=\(guardVersion) policy=\(settings.policy.rawValue) mode=\(settings.action.mode.rawValue) dryRun=\(dryRun) connectivity=\(settings.connectivity.enabled) desktop=\(settings.targets.desktop.enabled) cli=\(settings.targets.cli.enabled) browsers=\(settings.targets.browsers.enabled)")
        check()
        RunLoop.main.run()
    }
}
