import AppKit
import Foundation
import SystemConfiguration
import Darwin

private let clashID = "io.github.clash-verge-rev.clash-verge-rev"
private let claudeID = "com.anthropic.claudefordesktop"
private let guardVersion = "1.2.0"

func executablePath(for pid: pid_t) -> String? {
    // Signal 0 only checks existence/permission; it never signals the process.
    guard pid > 0, kill(pid, 0) == 0 else { return nil }
    // PROC_PIDPATHINFO_MAXSIZE is a C expression macro not imported by Swift.
    var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
    let length = buffer.withUnsafeMutableBytes {
        proc_pidpath(pid, $0.baseAddress, UInt32($0.count))
    }
    guard length > 0 else { return nil }
    return String(cString: buffer)
}

func allProcessIDs() -> [pid_t] {
    let capacity = Int(proc_listallpids(nil, 0)) + 128
    guard capacity > 128 else { return [] }
    var pids = [pid_t](repeating: 0, count: capacity)
    let count = pids.withUnsafeMutableBytes {
        proc_listallpids($0.baseAddress, Int32($0.count))
    }
    guard count > 0 else { return [] }
    return Array(pids.prefix(Int(count))).filter { $0 > 0 }
}

func applicationExecutablePaths(bundleID: String) -> Set<String> {
    var urls = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
        .compactMap { $0.executableURL }
    if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID),
       let executable = Bundle(url: url)?.executableURL {
        urls.append(executable)
    }
    return Set(urls.map { $0.resolvingSymlinksInPath().path })
}

// LaunchServices can briefly return no running apps even while Clash's process
// remains alive. Resolve its bundle once, then verify its exact executable in
// the kernel. Cached PIDs are revalidated, including against PID reuse.
final class ApplicationProcessMonitor {
    let expectedPaths: Set<String>
    let pathForPID: (pid_t) -> String?
    let listPIDs: () -> [pid_t]
    private(set) var processIdentifier: pid_t?

    init(expectedPaths: Set<String>, pathForPID: @escaping (pid_t) -> String? = executablePath,
         listPIDs: @escaping () -> [pid_t] = allProcessIDs) {
        self.expectedPaths = expectedPaths
        self.pathForPID = pathForPID
        self.listPIDs = listPIDs
    }

    func isRunning() -> Bool {
        if let pid = processIdentifier, let path = pathForPID(pid), expectedPaths.contains(path) {
            return true
        }
        processIdentifier = nil
        guard !expectedPaths.isEmpty else { return false }
        for pid in listPIDs() {
            if let path = pathForPID(pid), expectedPaths.contains(path) {
                processIdentifier = pid
                return true
            }
        }
        return false
    }
}

enum Policy: String, Codable { case system, either, tun }
struct ConnectivitySettings: Codable {
    var enabled = true
    var urls = ["https://claude.ai/", "https://api.anthropic.com/"]
    var intervalSeconds = 5.0
    var timeoutSeconds = 8.0
    var failureThreshold = 3
    var minimumFailureSeconds = 30.0
    var trafficGraceSeconds = 30.0
    var confirmationTimeoutSeconds = 8.0
    var confirmationURLs = ["https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204"]

    init() {}
    enum CodingKeys: String, CodingKey {
        case enabled, urls, intervalSeconds, timeoutSeconds, failureThreshold
        case minimumFailureSeconds, trafficGraceSeconds, confirmationTimeoutSeconds, confirmationURLs
    }
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? enabled
        urls = try c.decodeIfPresent([String].self, forKey: .urls) ?? urls
        intervalSeconds = try c.decodeIfPresent(Double.self, forKey: .intervalSeconds) ?? intervalSeconds
        timeoutSeconds = try c.decodeIfPresent(Double.self, forKey: .timeoutSeconds) ?? timeoutSeconds
        failureThreshold = try c.decodeIfPresent(Int.self, forKey: .failureThreshold) ?? failureThreshold
        minimumFailureSeconds = try c.decodeIfPresent(Double.self, forKey: .minimumFailureSeconds) ?? minimumFailureSeconds
        trafficGraceSeconds = try c.decodeIfPresent(Double.self, forKey: .trafficGraceSeconds) ?? trafficGraceSeconds
        confirmationTimeoutSeconds = try c.decodeIfPresent(Double.self, forKey: .confirmationTimeoutSeconds) ?? confirmationTimeoutSeconds
        confirmationURLs = try c.decodeIfPresent([String].self, forKey: .confirmationURLs) ?? confirmationURLs
    }

    var isValid: Bool {
        (1...4).contains(urls.count) && (2...30).contains(intervalSeconds) &&
        (1...15).contains(timeoutSeconds) && (2...10).contains(failureThreshold) &&
        (2...300).contains(minimumFailureSeconds) && (2...120).contains(trafficGraceSeconds) &&
        (1...15).contains(confirmationTimeoutSeconds) && (2...4).contains(confirmationURLs.count) &&
        Set(confirmationURLs.compactMap { URL(string: $0)?.host }).count >= 2 &&
        (urls + confirmationURLs).allSatisfy {
            guard let url = URL(string: $0) else { return false }
            return url.scheme == "https" && url.host != nil && url.user == nil && url.password == nil
        }
    }
}
struct PinnedProxy: Codable {
    let port: Int
    let group: String
    let allowedNodes: [String]
    let nodeType: String
}

struct Settings: Codable {
    var policy: Policy = .tun
    var socketPath: String = "/tmp/verge/verge-mihomo.sock"
    var connectivity = ConnectivitySettings()
    var pinnedProxy: PinnedProxy?

    init() {}
    enum CodingKeys: String, CodingKey { case policy, socketPath, connectivity, pinnedProxy }
    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        policy = try values.decodeIfPresent(Policy.self, forKey: .policy) ?? .tun
        socketPath = try values.decodeIfPresent(String.self, forKey: .socketPath) ?? socketPath
        connectivity = try values.decodeIfPresent(ConnectivitySettings.self, forKey: .connectivity) ?? ConnectivitySettings()
        pinnedProxy = try values.decodeIfPresent(PinnedProxy.self, forKey: .pinnedProxy)
        if let pin = pinnedProxy {
            guard (1...65535).contains(pin.port), !pin.group.isEmpty, !pin.allowedNodes.isEmpty,
                  pin.nodeType == "Vless", pin.allowedNodes.allSatisfy({ !$0.isEmpty }) else {
                throw DecodingError.dataCorruptedError(forKey: .pinnedProxy, in: values, debugDescription: "Invalid pinned proxy")
            }
        }
        guard connectivity.isValid else {
            throw DecodingError.dataCorruptedError(forKey: .connectivity, in: values, debugDescription: "Invalid HTTPS connectivity probe settings")
        }
    }
}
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
    var pinnedSelection: String? = nil
    var verificationDetail: String? = nil
    var usedIndividualLookups = false
    var offlineReason: String? = nil
}
enum Decision: String {
    case healthy = "protected"
    case offline = "protected-offline"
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
    case pinGroup = "pinned-selector-invalid"
    case pinRules = "pinned-rules-invalid"
    case pinUnverified = "pinned-proxy-unverified"
    case pinChecking = "pinned-proxy-rechecking"

    var shouldTerminate: Bool {
        switch self {
        case .healthy, .offline, .connectivityChecking, .coreChecking, .pinChecking: return false
        default: return true
        }
    }
}

enum ConnectivityEvidence { case reachable, confirmedFailure, inconclusive }
struct ConnectivityTracker {
    var failureThreshold: Int
    var minimumFailureSeconds: Double = 30
    private(set) var failures = 0
    private(set) var hasReachableResult = false
    private(set) var firstFailureAt: Double?
    private(set) var lastFailureAt: Double?

    var decision: Decision {
        if failures >= failureThreshold, let first = firstFailureAt, let last = lastFailureAt,
           last - first >= minimumFailureSeconds { return .nodeUnavailable }
        if failures > 0 { return .connectivityChecking }
        return hasReachableResult ? .healthy : .connectivityChecking
    }

    mutating func record(_ evidence: ConnectivityEvidence, now: Double) {
        switch evidence {
        case .reachable:
            hasReachableResult = true
            failures = 0
            firstFailureAt = nil
            lastFailureAt = nil
        case .confirmedFailure:
            if firstFailureAt == nil { firstFailureAt = now }
            lastFailureAt = now
            failures = min(failures + 1, failureThreshold)
        case .inconclusive:
            hasReachableResult = false
            failures = 0
            firstFailureAt = nil
            lastFailureAt = nil
        }
    }
}

func uptimeSeconds() -> Double { Double(DispatchTime.now().uptimeNanoseconds) / 1_000_000_000 }

struct ProbeOutcome {
    var host: String
    var exitCode: Int32
    var httpStatus: Int
    // An authenticated HTTPS response, including 403/404/429/5xx, proves
    // transport connectivity; it does not establish Claude service health.
    var reachable: Bool { exitCode == 0 && (100...599).contains(httpStatus) }
    var description: String { "\(host):curl=\(exitCode),http=\(httpStatus)" }
}
struct ProbeResult {
    var outcomes: [ProbeOutcome]
    var reachable: Bool { outcomes.contains { $0.reachable } }
    var description: String { outcomes.isEmpty ? "proxy-port-unavailable" : outcomes.map { $0.description }.joined(separator: ";") }
}

func probeConnectivity(endpoint: ProxyEndpoint?, options: ConnectivitySettings) -> ProbeResult {
    guard let endpoint else { return ProbeResult(outcomes: []) }
    // Explicit proxy + empty no-proxy list prevent direct fallback. --disable
    // must be the first argument so ~/.curlrc cannot alter these probes.
    // Each request is HEAD-only, verifies TLS, sends no cookies or credentials,
    // and has a hard transfer timeout. Start both before waiting on either.
    var running: [(Process, Pipe, String)] = []
    var outcomes: [ProbeOutcome] = []
    for url in options.urls {
        let process = Process()
        let output = Pipe()
        let host = URL(string: url)?.host ?? "invalid-url"
        process.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        process.arguments = ["--disable", "--silent", "--head", "--globoff", "--proto", "=https",
            "--proxy", endpoint.url, "--noproxy", "", "--connect-timeout", String(options.timeoutSeconds),
            "--max-time", String(options.timeoutSeconds), "--output", "/dev/null", "--write-out", "%{http_code}", "--url", url]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            running.append((process, output, host))
        } catch { outcomes.append(ProbeOutcome(host: host, exitCode: -1, httpStatus: 0)) }
    }
    for (process, output, host) in running {
        process.waitUntilExit()
        let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        outcomes.append(ProbeOutcome(host: host, exitCode: process.terminationStatus,
            httpStatus: Int(text.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0))
    }
    return ProbeResult(outcomes: outcomes)
}
func decide(_ s: Snapshot, policy: Policy) -> Decision {
    if !s.clashRunning { return .clashClosed }
    if s.directMode { return .direct }
    // A failed secondary query must never hide an explicit TUN shutdown.
    if policy == .tun && s.coreAvailable && !s.tun { return .tunOff }
    if let problem = s.pinnedIssue { return problem }
    if !s.coreAvailable { return .coreStopped }
    switch policy {
    case .system: return s.systemProxy ? .healthy : .systemOff
    case .either: return s.systemProxy || s.tun ? .healthy : .allOff
    case .tun: return s.tun ? .healthy : .tunOff
    }
}

struct CoreIdentity: Equatable {
    let pid: pid_t
    let path: String
    let startSeconds: UInt64?
    let startMicroseconds: UInt64?

    init?(pid: pid_t) {
        guard pid > 0 else { return nil }
        // A service-mode core may run as root. macOS still exposes its
        // executable path even when it withholds the process start time.
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let pathLength = buffer.withUnsafeMutableBytes { proc_pidpath(pid, $0.baseAddress, UInt32($0.count)) }
        guard pathLength > 0 else { return nil }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        let hasStart = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size && info.pbi_start_tvsec > 0
        self.pid = pid
        path = String(cString: buffer)
        startSeconds = hasStart ? info.pbi_start_tvsec : nil
        startMicroseconds = hasStart ? info.pbi_start_tvusec : nil
    }

    func isSameProcess() -> Bool? {
        if let current = CoreIdentity(pid: pid) {
            guard path == current.path else { return false }
            guard let startSeconds else { return true }
            guard let currentSeconds = current.startSeconds else { return nil }
            return startSeconds == currentSeconds && startMicroseconds == current.startMicroseconds
        }
        let result = kill(pid, 0)
        return result == -1 && errno == ESRCH ? false : nil
    }
}

struct VerifiedTUN {
    let device: String
    let core: CoreIdentity?
    let routes: [String]
}

enum TUNEvidence { case active, tunnelDown, coreDown, inconclusive }

func routeInterface(for destination: String) -> String? {
    // Query the kernel routing table. This command does not send a packet.
    let process = Process()
    let output = Pipe()
    let complete = DispatchSemaphore(value: 0)
    process.executableURL = URL(fileURLWithPath: "/sbin/route")
    process.arguments = ["-n", "get", destination]
    process.standardOutput = output
    process.standardError = FileHandle.nullDevice
    process.terminationHandler = { _ in complete.signal() }
    do { try process.run() } catch { return nil }
    guard complete.wait(timeout: .now() + 0.35) == .success else {
        if process.isRunning { process.terminate() }
        return nil
    }
    guard process.terminationStatus == 0 else { return nil }
    let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    for line in text.split(separator: "\n") {
        let fields = line.split(whereSeparator: { $0.isWhitespace })
        if fields.count == 2 && fields[0] == "interface:" { return String(fields[1]) }
    }
    return nil
}

func captureTUN(for sample: Snapshot, reusing baseline: VerifiedTUN?) -> VerifiedTUN? {
    guard sample.clashRunning && sample.coreAvailable && !sample.directMode && sample.tun,
          let device = sample.tunDevice else { return nil }
    if let baseline, baseline.device == device && baseline.core == sample.coreIdentity { return baseline }
    let candidates = ["1.1.1.1", "9.9.9.9", "208.67.222.222"]
    let routes = candidates.filter { routeInterface(for: $0) == device }
    return VerifiedTUN(device: device, core: sample.coreIdentity, routes: routes)
}

func inspectTUN(_ baseline: VerifiedTUN?) -> TUNEvidence {
    guard let baseline else { return .inconclusive }
    let liveCore = baseline.core?.isSameProcess()
    if liveCore == false { return .coreDown }
    guard let up = tunInterfaceIsUp(baseline.device) else { return .inconclusive }
    if !up { return .tunnelDown }
    guard liveCore == true && baseline.routes.count >= 2 else { return .inconclusive }
    let interfaces = baseline.routes.map { routeInterface(for: $0) }
    if interfaces.contains(where: { $0 != nil && $0 != baseline.device }) { return .tunnelDown }
    return interfaces.allSatisfy { $0 == baseline.device } ? .active : .inconclusive
}

// Only inconclusive readings enter this window. A full verification resets it.
// Count completed polls, not individual requests or the fast in-poll retry.
struct PinRecheck {
    static let minimumSeconds = 30.0
    static let minimumPolls = 3
    private(set) var since: Double?
    private(set) var polls = 0

    mutating func next(now: Double) -> Decision {
        if since == nil { since = now }
        polls += 1
        let elapsed = now - (since ?? now)
        return polls >= Self.minimumPolls && elapsed >= Self.minimumSeconds ? .pinUnverified : .pinChecking
    }
}

struct LocalCoreCheck {
    static let graceSeconds = 45.0
    private(set) var baseline: VerifiedTUN?
    private var inconclusiveSince: Double?
    private(set) var recheck = PinRecheck()

    mutating func decision(for sample: Snapshot, policy: Policy, now: Double,
                           verified: VerifiedTUN?, evidence: TUNEvidence) -> Decision {
        let raw = decide(sample, policy: policy)
        // Changing from an incomplete pin check to a stalled /configs request
        // does not constitute a recovery or restart the recheck clock.
        if raw == .pinUnverified || (raw == .coreStopped && recheck.since != nil) {
            if evidence == .tunnelDown || evidence == .coreDown {
                self = LocalCoreCheck()
                return evidence == .tunnelDown ? .tunOff : .coreStopped
            }
            if baseline == nil { baseline = verified }
            return recheck.next(now: now)
        }
        recheck = PinRecheck()
        guard raw == .coreStopped && policy == .tun else {
            inconclusiveSince = nil
            baseline = raw == .healthy ? verified : nil
            // Connectivity is a liveness signal, never a substitute for validation.
            // Do not carry an offline result into a later unverified poll.
            if raw == .healthy, policy == .tun, sample.pinnedSelection != nil, sample.offlineReason != nil {
                return .offline
            }
            return raw
        }
        guard baseline != nil else { return .coreStopped }
        switch evidence {
        case .active:
            inconclusiveSince = nil
            return .coreChecking
        case .tunnelDown, .coreDown:
            baseline = nil
            return evidence == .tunnelDown ? .tunOff : .coreStopped
        case .inconclusive:
            let began = inconclusiveSince ?? now
            inconclusiveSince = began
            return now - began < Self.graceSeconds ? .coreChecking : .coreStopped
        }
    }
}

func log(_ message: String) {
    let line = "\(ISO8601DateFormatter().string(from: Date())) \(message)\n"
    FileHandle.standardOutput.write(Data(line.utf8))
}

func waitForIO(_ fd: Int32, events: Int16, deadline: UInt64) -> Bool {
    while DispatchTime.now().uptimeNanoseconds < deadline {
        let now = DispatchTime.now().uptimeNanoseconds
        guard now < deadline else { return false }
        let milliseconds = Int32(max(1, (deadline - now) / 1_000_000))
        var descriptor = pollfd(fd: fd, events: events, revents: 0)
        let result = poll(&descriptor, 1, milliseconds)
        if result > 0 { return descriptor.revents & (events | Int16(POLLHUP)) != 0 }
        if result == 0 || errno != EINTR { return false }
    }
    return false
}

struct ControllerReply {
    var status: Int
    var json: [String: Any]?
}
// GET-only controller requests. Connection inspection uses metadata/counters,
// never message bodies, cookies, credentials, or subscription configuration.
func controllerRequest(socketPath: String, path: String = "/configs", timeout: Double = 0.7,
                       recordPeer: ((pid_t) -> Void)? = nil) -> ControllerReply? {
    guard path.hasPrefix("/"), !path.contains("\r"), !path.contains("\n") else { return nil }
    var address = sockaddr_un()
    let pathBytes = Array(socketPath.utf8) + [UInt8(0)]
    guard pathBytes.count <= MemoryLayout.size(ofValue: address.sun_path) else { return nil }
    address.sun_family = sa_family_t(AF_UNIX)
    address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    withUnsafeMutableBytes(of: &address.sun_path) { dest in
        dest.copyBytes(from: pathBytes)
    }
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { return nil }
    defer { close(fd) }
    let deadline = DispatchTime.now().uptimeNanoseconds + UInt64(timeout * 1_000_000_000)
    guard fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) == 0 else { return nil }
    var noSigPipe: Int32 = 1
    _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout.size(ofValue: noSigPipe)))
    let connected = withUnsafePointer(to: &address) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    if connected != 0 {
        guard errno == EINPROGRESS, waitForIO(fd, events: Int16(POLLOUT), deadline: deadline) else { return nil }
        var error: Int32 = 0
        var size = socklen_t(MemoryLayout.size(ofValue: error))
        guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0, error == 0 else { return nil }
    }
    if let recordPeer {
        var pid: pid_t = 0
        var size = socklen_t(MemoryLayout<pid_t>.size)
        if getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &size) == 0 { recordPeer(pid) }
    }
    let request = Data("GET \(path) HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n".utf8)
    var offset = 0
    while offset < request.count {
        guard waitForIO(fd, events: Int16(POLLOUT), deadline: deadline) else { return nil }
        let written = request.withUnsafeBytes { send(fd, $0.baseAddress!.advanced(by: offset), $0.count - offset, 0) }
        if written < 0 && (errno == EAGAIN || errno == EINTR) { continue }
        guard written > 0 else { return nil }
        offset += written
    }
    var response = Data()
    var buffer = [UInt8](repeating: 0, count: 16_384)
    while response.count < 4_194_304 {
        guard waitForIO(fd, events: Int16(POLLIN), deadline: deadline) else { return nil }
        let count = recv(fd, &buffer, buffer.count, 0)
        if count == 0 { break }
        if count < 0 && (errno == EAGAIN || errno == EINTR) { continue }
        if count < 0 { return nil }
        response.append(contentsOf: buffer.prefix(count))
    }
    guard response.count < 4_194_304,
          let split = response.range(of: Data("\r\n\r\n".utf8)),
          let headers = String(data: response[..<split.lowerBound], encoding: .utf8),
          let first = headers.split(separator: "\r\n").first
    else { return nil }
    let fields = first.split(separator: " ")
    guard fields.count >= 2, let status = Int(fields[1]) else { return nil }
    let json = try? JSONSerialization.jsonObject(with: response[split.upperBound...]) as? [String: Any]
    return ControllerReply(status: status, json: json)
}

func coreJSON(socketPath: String, path: String) -> [String: Any]? {
    guard let reply = controllerRequest(socketPath: socketPath, path: path), reply.status == 200 else { return nil }
    return reply.json
}
func coreConfiguration(socketPath: String) -> [String: Any]? {
    coreJSON(socketPath: socketPath, path: "/configs")
}

struct ClaudeConnection {
    var id: String
    var download: Int64
    var chains: [String]
}
struct ClaudeConnections {
    var entries: [ClaudeConnection]
    var nodes: Set<String> { Set(entries.compactMap { $0.chains.first }) }
}
func claudeProcessPrefixes() -> [String] {
    var paths = ["/Applications/Claude.app/"]
    if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: claudeID) {
        paths.append(url.resolvingSymlinksInPath().path + "/")
    }
    paths.append(NSHomeDirectory() + "/Library/Application Support/Claude/claude-code/")
    return Array(Set(paths))
}
func isClaudeHost(_ host: String) -> Bool {
    let host = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
    return ["claude.ai", "claude.com", "anthropic.com", "anthropic.ai", "claudeusercontent.com"].contains {
        host == $0 || host.hasSuffix("." + $0)
    }
}
func readClaudeConnections(socketPath: String, prefixes: [String]) -> ClaudeConnections? {
    guard let json = coreJSON(socketPath: socketPath, path: "/connections"),
          let rows = json["connections"] as? [[String: Any]] else { return nil }
    var entries: [ClaudeConnection] = []
    for row in rows {
        guard let metadata = row["metadata"] as? [String: Any],
              let host = metadata["host"] as? String, isClaudeHost(host) else { continue }
        // Missing process attribution cannot establish that Claude is idle.
        guard let process = metadata["processPath"] as? String, !process.isEmpty else { return nil }
        guard prefixes.contains(where: { process.hasPrefix($0) }) else { continue }
        guard let id = row["id"] as? String,
              let bytes = row["download"] as? NSNumber, bytes.int64Value >= 0 else { return nil }
        entries.append(ClaudeConnection(id: id, download: bytes.int64Value, chains: row["chains"] as? [String] ?? []))
    }
    return ClaudeConnections(entries: entries)
}
struct ClaudeTrafficTracker {
    private var previous: [String: Int64] = [:]
    private(set) var lastSampleAt: Double?
    private(set) var lastReceiveAt: Double?
    private(set) var nodes = Set<String>()

    mutating func observe(_ sample: ClaudeConnections?, now: Double) {
        guard let sample else { return }
        var current: [String: Int64] = [:]
        for entry in sample.entries {
            if let old = previous[entry.id], entry.download > old {
                lastReceiveAt = now
            } else if lastSampleAt != nil, previous[entry.id] == nil, entry.download > 0 {
                lastReceiveAt = now
            }
            current[entry.id] = entry.download
        }
        previous = current
        nodes = sample.nodes
        lastSampleAt = now
    }
    func receivedRecently(now: Double, grace: Double) -> Bool {
        guard let time = lastReceiveAt else { return false }
        return now >= time && now - time <= grace
    }
    func isFresh(now: Double) -> Bool {
        guard let time = lastSampleAt else { return false }
        return now >= time && now - time <= 3
    }
}

enum NodeVerdict: String { case reachable, unreachable, unknown }
struct NodeAssessment {
    var verdict: NodeVerdict
    var nodes: [String]
    var detail: String
}
func encodedSegment(_ value: String) -> String {
    value.addingPercentEncoding(withAllowedCharacters: CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")) ?? ""
}
func resolveClaudeNodes(socketPath: String, connections: ClaudeConnections?, mode: String, hosts: [String]) -> [String]? {
    guard let proxies = coreJSON(socketPath: socketPath, path: "/proxies")?["proxies"] as? [String: [String: Any]] else { return nil }
    var roots = Set<String>()
    if let connections, !connections.entries.isEmpty {
        for entry in connections.entries {
            guard let first = entry.chains.first, let last = entry.chains.last else { return nil }
            roots.insert(first)
            roots.insert(last)
        }
    } else if mode == "global" {
        roots.insert("GLOBAL")
    } else {
        guard let rules = coreJSON(socketPath: socketPath, path: "/rules")?["rules"] as? [[String: Any]] else { return nil }
        for host in hosts {
            var target: String?
            for rule in rules {
                if (rule["extra"] as? [String: Any])?["disabled"] as? Bool == true { continue }
                let type = (rule["type"] as? String ?? "").lowercased().replacingOccurrences(of: "-", with: "")
                let payload = (rule["payload"] as? String ?? "").lowercased()
                let matched: Bool
                switch type {
                case "domain": matched = host == payload
                case "domainsuffix": matched = host == payload || host.hasSuffix("." + payload)
                case "domainkeyword": matched = host.contains(payload)
                default:
                    // Do not guess through an opaque rule-set, process rule,
                    // logical rule or IP rule that may precede the domain rule.
                    return nil
                }
                if matched { target = rule["proxy"] as? String; break }
            }
            guard let target else { return nil }
            roots.insert(target)
        }
    }
    func leaf(_ name: String, seen: Set<String>) -> String? {
        guard !seen.contains(name), seen.count < 12, let proxy = proxies[name],
              let type = proxy["type"] as? String else { return nil }
        let typeName = type.lowercased()
        if ["selector", "urltest", "fallback"].contains(typeName) {
            guard let now = proxy["now"] as? String else { return nil }
            return leaf(now, seen: seen.union([name]))
        }
        if ["direct", "reject", "rejectdrop", "pass", "compatible", "dns", "loadbalance", "relay"].contains(typeName) || proxy["all"] != nil {
            return nil
        }
        return name
    }
    var nodes = Set<String>()
    for root in roots {
        guard let node = leaf(root, seen: []) else { return nil }
        nodes.insert(node)
    }
    guard (1...4).contains(nodes.count) else { return nil }
    return nodes.sorted()
}
func nodeTestVerdict(_ reply: ControllerReply?) -> NodeVerdict {
    guard let reply, let json = reply.json else { return .unknown }
    if reply.status == 200, let delay = json["delay"] as? Int, delay > 0 { return .reachable }
    if [503, 504].contains(reply.status), json["message"] as? String != nil { return .unreachable }
    return .unknown
}
final class NodeResultBox {
    private let lock = NSLock()
    private var results: [NodeVerdict] = []
    func append(_ result: NodeVerdict) { lock.lock(); results.append(result); lock.unlock() }
    func snapshot() -> [NodeVerdict] { lock.lock(); defer { lock.unlock() }; return results }
}
func confirmClaudeNodes(settings: Settings, connections: ClaudeConnections?, mode: String) -> NodeAssessment {
    let hosts = settings.connectivity.urls.compactMap { URL(string: $0)?.host?.lowercased() }
    guard let nodes = resolveClaudeNodes(socketPath: settings.socketPath, connections: connections, mode: mode, hosts: hosts) else {
        return NodeAssessment(verdict: .unknown, nodes: [], detail: "route-not-confirmed")
    }
    let group = DispatchGroup()
    let results = NodeResultBox()
    for node in nodes {
        for url in settings.connectivity.confirmationURLs {
            var components = URLComponents()
            components.queryItems = [URLQueryItem(name: "url", value: url),
                URLQueryItem(name: "timeout", value: String(Int(settings.connectivity.confirmationTimeoutSeconds * 1000))),
                URLQueryItem(name: "expected", value: "200-599")]
            let path = "/proxies/\(encodedSegment(node))/delay?\(components.percentEncodedQuery ?? "")"
            group.enter()
            DispatchQueue.global(qos: .utility).async {
                let reply = controllerRequest(socketPath: settings.socketPath, path: path,
                    timeout: settings.connectivity.confirmationTimeoutSeconds + 1)
                results.append(nodeTestVerdict(reply))
                group.leave()
            }
        }
    }
    group.wait()
    guard resolveClaudeNodes(socketPath: settings.socketPath, connections: connections, mode: mode, hosts: hosts) == nodes else {
        return NodeAssessment(verdict: .unknown, nodes: nodes, detail: "route-changed-during-confirmation")
    }
    let values = results.snapshot()
    let verdict: NodeVerdict = values.contains(.reachable) ? .reachable :
        (values.count == nodes.count * settings.connectivity.confirmationURLs.count && values.allSatisfy { $0 == .unreachable } ? .unreachable : .unknown)
    return NodeAssessment(verdict: verdict, nodes: nodes, detail: "nodes=\(nodes.count),checks=\(values.count),result=\(verdict.rawValue)")
}

func clashSystemProxy(_ config: [String: Any]) -> Bool {
    guard let proxy = SCDynamicStoreCopyProxies(nil) as? [String: Any],
          (proxy[kSCPropNetProxiesHTTPSEnable as String] as? NSNumber)?.boolValue == true,
          let host = proxy[kSCPropNetProxiesHTTPSProxy as String] as? String,
          ["127.0.0.1", "localhost", "::1", "[::1]"].contains(host.lowercased()),
          let port = proxy[kSCPropNetProxiesHTTPSPort as String] as? Int,
          port > 0
    else { return false }
    let validPorts = [config["mixed-port"] as? Int, config["port"] as? Int].compactMap { $0 }.filter { $0 > 0 }
    return validPorts.contains(port)
}

func configuredTUNDevice(_ config: [String: Any]) -> String? {
    guard let tun = config["tun"] as? [String: Any],
          tun["enable"] as? Bool == true,
          tun["auto-route"] as? Bool == true,
          let device = tun["device"] as? String,
          !device.isEmpty
    else { return nil }
    return device
}

func tunInterfaceIsUp(_ device: String) -> Bool? {
    var interfaces: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&interfaces) == 0, let first = interfaces else { return nil }
    defer { freeifaddrs(interfaces) }
    var current: UnsafeMutablePointer<ifaddrs>? = first
    while let entry = current {
        if String(cString: entry.pointee.ifa_name) == device,
           entry.pointee.ifa_flags & UInt32(IFF_UP) != 0 { return true }
        current = entry.pointee.ifa_next
    }
    return false
}

// Check the listening socket without generating proxy requests or DNS lookups.
// In service mode the core runs as root, so lsof may hide its descriptors.
func ownsListener(_ listing: String, port: Int, corePID: pid_t) -> Bool {
    for row in listing.split(separator: "\n") {
        let fields = row.split(whereSeparator: { $0.isWhitespace })
        guard fields.count > 10, fields[0] == "tcp4", fields[5] == "LISTEN" else { continue }
        if fields[3] == "127.0.0.1.\(port)" && Int32(fields[10]) == corePID { return true }
    }
    return false
}

func listenerTable() -> String? {
    let task = Process()
    let output = Pipe()
    task.executableURL = URL(fileURLWithPath: "/usr/sbin/netstat")
    task.arguments = ["-anv", "-p", "tcp", "-f", "inet"]
    task.standardOutput = output
    task.standardError = FileHandle.nullDevice
    do { try task.run() } catch { return nil }
    let watchdog = DispatchWorkItem {
        if task.isRunning { task.terminate() }
    }
    DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 2, execute: watchdog)
    defer { watchdog.cancel() }
    let bytes = output.fileHandleForReading.readDataToEndOfFile()
    task.waitUntilExit()
    guard task.terminationStatus == 0, let text = String(data: bytes, encoding: .utf8),
          text.contains("Local Address"), text.contains("pid") else { return nil }
    return text
}

func pinnedMembers(_ pin: PinnedProxy, group: [String: Any]) -> [String]? {
    guard group["type"] as? String == "Selector",
          let names = group["all"] as? [String], let selected = group["now"] as? String,
          names.contains(selected), names.contains("REJECT"), Set(names).count == names.count,
          names.allSatisfy({ $0 == "REJECT" || pin.allowedNodes.contains($0) }) else { return nil }
    return names
}

func verifiedSelection(_ pin: PinnedProxy, proxies: [String: [String: Any]]) -> String? {
    guard let group = proxies[pin.group], let names = pinnedMembers(pin, group: group),
          let selected = group["now"] as? String,
          proxies["REJECT"]?["type"] as? String == "Reject" else { return nil }
    for name in names where name != "REJECT" {
        guard let leaf = proxies[name],
              leaf["type"] as? String == pin.nodeType, leaf["all"] == nil,
              (leaf["dialer-proxy"] as? String ?? "").isEmpty else { return nil }
    }
    return selected
}

let pinnedDomains: Set<String> = [
    "claude.ai", "claude.com", "anthropic.com", "anthropic.ai",
    "claudeusercontent.com", "claudemcpcontent.com", "claudemcpclient.com"
]

func rulesArePinned(_ rules: [[String: Any]], group: String) -> Bool {
    var matched = Set<String>()
    for rule in rules.prefix(pinnedDomains.count) {
        guard rule["type"] as? String == "DomainSuffix",
              rule["proxy"] as? String == group,
              (rule["extra"] as? [String: Any])?["disabled"] as? Bool != true,
              let domain = rule["payload"] as? String else { return false }
        matched.insert(domain.lowercased())
    }
    return matched == pinnedDomains
}

// Record which local check failed, without logging controller data or credentials.
func readControl(_ path: String, socketPath: String, detail: inout String?, timeout: Double = 0.7,
                 recordPeer: ((pid_t) -> Void)? = nil) -> [String: Any]? {
    let started = uptimeSeconds()
    guard let reply = controllerRequest(socketPath: socketPath, path: path, timeout: timeout, recordPeer: recordPeer) else {
        let elapsed = uptimeSeconds() - started
        let reason = elapsed >= timeout - 0.01 ? "timeout" : "transport-or-framing"
        detail = "\(path):\(reason):\(Int(elapsed * 1000))ms"
        return nil
    }
    guard reply.status == 200 else {
        detail = "\(path):http-\(reply.status)"
        return nil
    }
    guard let json = reply.json else {
        detail = "\(path):invalid-json"
        return nil
    }
    return json
}

// Avoid accepting a partial snapshot from a controller that restarted mid-check.
func readFromCore(_ path: String, socketPath: String, peer: CoreIdentity,
                  timeout: Double, detail: inout String?) -> [String: Any]? {
    var respondingPID: pid_t?
    let result = readControl(path, socketPath: socketPath, detail: &detail, timeout: timeout,
                             recordPeer: { respondingPID = $0 })
    guard result != nil else { return nil }
    guard respondingPID == peer.pid else {
        detail = "controller:peer-changed"
        return nil
    }
    return result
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

func inspectPin(_ pin: PinnedProxy, socketPath: String, sample: inout Snapshot, retry: Bool) -> Decision? {
    guard sample.proxyMode == "rule" else { return .pinRules }
    guard let peer = sample.coreIdentity else {
        sample.verificationDetail = "core-identity:unavailable"
        return .pinUnverified
    }
    guard let table = listenerTable() else {
        sample.verificationDetail = "listener-table:unavailable"
        return .pinUnverified
    }
    guard ownsListener(table, port: pin.port, corePID: peer.pid) else { return .pinPort }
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
    if let proxies = tableData {
        guard let selected = verifiedSelection(pin, proxies: proxies) else { return .pinGroup }
        sample.pinnedSelection = selected
    }
    // Verify the rules even if the selector query failed. A confirmed DIRECT
    // rule must take precedence over the controller's retry window.
    var ruleIssue: String?
    let response = readFromCore("/rules", socketPath: socketPath, peer: peer,
                                timeout: retry ? 1.6 : 0.7, detail: &ruleIssue)
    guard let rules = response?["rules"] as? [[String: Any]] else {
        sample.verificationDetail = ruleIssue ?? "/rules:invalid-response"
        return .pinUnverified
    }
    guard rulesArePinned(rules, group: pin.group) else { return .pinRules }
    guard let selected = sample.pinnedSelection else { return .pinUnverified }
    if selected == "REJECT" {
        sample.offlineReason = "selector-reject"
    } else if tableData?[selected]?["alive"] as? Bool == false {
        sample.offlineReason = "node-reported-offline"
    }
    return nil
}

func snapshot(settings: Settings, clashRunning running: Bool, checkPin: Bool = true,
              retry: Bool = false) -> Snapshot {
    var coreIdentity: CoreIdentity?
    var detail: String?
    guard running, let config = readControl("/configs", socketPath: settings.socketPath, detail: &detail,
                                          timeout: retry ? 1.6 : 0.7, recordPeer: {
        coreIdentity = CoreIdentity(pid: $0)
    }) else {
        return Snapshot(clashRunning: running, coreAvailable: false, directMode: false, systemProxy: false, tun: false,
                        coreIdentity: coreIdentity, verificationDetail: detail)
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
    if checkPin, let pin = settings.pinnedProxy, !sample.directMode, settings.policy != .tun || sample.tun {
        let issue = inspectPin(pin, socketPath: settings.socketPath, sample: &sample, retry: retry)
        sample.pinnedIssue = issue
    }
    return sample
}

// The runtime and --status must use the same fallback. The first snapshot is
// discarded on a retry, so every accepted check has current, consistent data.
func checkedSnapshot(settings: Settings, clashRunning: Bool, checkPin: Bool) -> Snapshot {
    let first = snapshot(settings: settings, clashRunning: clashRunning, checkPin: checkPin)
    guard first.clashRunning, !first.directMode, !first.coreAvailable || first.pinnedIssue != nil else {
        return first
    }
    usleep(200_000)
    let second = snapshot(settings: settings, clashRunning: clashRunning, checkPin: checkPin, retry: true)
    if let issue = first.pinnedIssue, issue != .pinUnverified,
       !second.coreAvailable || second.pinnedIssue == .pinUnverified {
        return first
    }
    return second
}

func selfTest() {
    let pin = PinnedProxy(port: 17897, group: "Pinned", allowedNodes: ["main", "spare"], nodeType: "Vless")
    var proxies: [String: [String: Any]] = [
        "Pinned": ["type": "Selector", "all": ["main", "spare", "REJECT"], "now": "main"],
        "main": ["type": "Vless"], "spare": ["type": "Vless"], "REJECT": ["type": "Reject"]
    ]
    precondition(verifiedSelection(pin, proxies: proxies) == "main")
    proxies["Pinned"]?["now"] = "spare"
    precondition(verifiedSelection(pin, proxies: proxies) == "spare")
    proxies["Pinned"]?["now"] = "REJECT"
    precondition(verifiedSelection(pin, proxies: proxies) == "REJECT")
    proxies["Pinned"]?["now"] = "DIRECT"
    precondition(verifiedSelection(pin, proxies: proxies) == nil)
    proxies["Pinned"]?["now"] = "main"
    proxies["spare"]?["type"] = "Direct"
    precondition(verifiedSelection(pin, proxies: proxies) == nil)
    proxies["spare"]?["type"] = "Vless"
    proxies["Pinned"]?["all"] = ["main", "OTHER", "REJECT"]
    precondition(verifiedSelection(pin, proxies: proxies) == nil)
    proxies["Pinned"]?["all"] = ["main", "REJECT"]
    proxies["main"]?["dialer-proxy"] = "PROXY"
    precondition(verifiedSelection(pin, proxies: proxies) == nil)
    let listing = "tcp4 0 0 127.0.0.1.17897 *.* LISTEN 0 0 131072 131072 123 0"
    precondition(ownsListener(listing, port: 17897, corePID: 123))
    precondition(!ownsListener(listing, port: 7897, corePID: 123))
    precondition(!ownsListener(listing, port: 17897, corePID: 999))
    var rules = pinnedDomains.map { ["type": "DomainSuffix", "payload": $0, "proxy": "Pinned"] }
    precondition(rulesArePinned(rules, group: pin.group))
    rules[0]["proxy"] = "DIRECT"
    precondition(!rulesArePinned(rules, group: pin.group))
    for issue in [Decision.pinRules, .pinGroup, .pinPort, .pinUnverified] {
        let sample = Snapshot(clashRunning: true, coreAvailable: true, directMode: false,
                              systemProxy: true, tun: true, pinnedIssue: issue)
        precondition(decide(sample, policy: .tun) == issue && issue.shouldTerminate)
    }
    print("PASS: pinned group, REJECT, direct and chained nodes, listener ownership, domain precedence")
    var count = 0
    for policy in [Policy.system, .either, .tun] {
        for bits in 0..<32 {
            let s = Snapshot(clashRunning: bits & 1 != 0, coreAvailable: bits & 2 != 0,
                             directMode: bits & 4 != 0, systemProxy: bits & 8 != 0, tun: bits & 16 != 0)
            let result = decide(s, policy: policy)
            let routeAvailable: Bool
            switch policy {
            case .system: routeAvailable = s.systemProxy
            case .either: routeAvailable = s.systemProxy || s.tun
            case .tun: routeAvailable = s.tun
            }
            let expectedHealthy = s.clashRunning && s.coreAvailable && !s.directMode && routeAvailable
            precondition((result == .healthy) == expectedHealthy, "Incorrect decision for \(bits), \(policy)")
            count += 1
        }
    }
    precondition(coreConfiguration(socketPath: "/tmp/claude-proxy-guard-does-not-exist.sock") == nil)
    precondition(decide(Snapshot(clashRunning: true, coreAvailable: true, directMode: false, systemProxy: true, tun: false), policy: .tun) == .tunOff)
    precondition(decide(Snapshot(clashRunning: true, coreAvailable: true, directMode: false, systemProxy: false, tun: true), policy: .tun) == .healthy)
    print("PASS: \(count) state combinations; TUN required even with system proxy; unavailable socket handled")

    let tunnel = "utun1024"
    let healthy = Snapshot(clashRunning: true, coreAvailable: true, directMode: false,
                           systemProxy: true, tun: true, tunDevice: tunnel)
    let missingCore = Snapshot(clashRunning: true, coreAvailable: false, directMode: false,
                               systemProxy: false, tun: false)
    var localCore = LocalCoreCheck()
    let baseline = VerifiedTUN(device: tunnel, core: nil, routes: ["1.1.1.1", "9.9.9.9"])
    var waiting = healthy
    waiting.pinnedSelection = "main"
    waiting.offlineReason = "node-reported-offline"
    var offlineState = LocalCoreCheck()
    for t in [0.0, 30.0, 300.0, 3600.0, 86400.0] {
        let state = offlineState.decision(for: waiting, policy: .tun, now: t, verified: baseline, evidence: .active)
        precondition(state == .offline && !state.shouldTerminate && offlineState.recheck.polls == 0)
    }
    var ambiguous = waiting
    ambiguous.pinnedIssue = .pinUnverified
    precondition(offlineState.decision(for: ambiguous, policy: .tun, now: 86401, verified: baseline, evidence: .active) == .pinChecking)
    precondition(offlineState.decision(for: ambiguous, policy: .tun, now: 86405, verified: baseline, evidence: .active) == .pinChecking)
    precondition(offlineState.decision(for: ambiguous, policy: .tun, now: 86431, verified: baseline, evidence: .active) == .pinUnverified)
    for issue in [Decision.pinGroup, .pinRules, .pinPort] {
        var unsafe = waiting
        unsafe.pinnedIssue = issue
        precondition(offlineState.decision(for: unsafe, policy: .tun, now: 86432, verified: baseline, evidence: .active) == issue)
    }
    precondition(offlineState.decision(for: healthy, policy: .tun, now: 86433, verified: baseline, evidence: .active) == .healthy)
    print("PASS: verified offline waits indefinitely, never overrides a security failure or the unverified deadline")
    var uncertain = healthy
    uncertain.pinnedIssue = .pinUnverified
    var tracker = LocalCoreCheck()
    func check(_ sample: Snapshot, _ time: Double, _ evidence: TUNEvidence = .active) -> Decision {
        tracker.decision(for: sample, policy: .tun, now: time, verified: baseline, evidence: evidence)
    }
    precondition(check(healthy, 0) == .healthy)
    precondition(check(uncertain, 1) == .pinChecking && !Decision.pinChecking.shouldTerminate)
    precondition(check(uncertain, 32) == .pinChecking, "Two polls are insufficient")
    precondition(check(healthy, 33) == .healthy && tracker.recheck.polls == 0)
    precondition(check(uncertain, 34) == .pinChecking)
    precondition(check(missingCore, 35) == .pinChecking)
    precondition(check(uncertain, 63.9) == .pinChecking)
    precondition(check(uncertain, 64) == .pinUnverified && Decision.pinUnverified.shouldTerminate)
    precondition(check(healthy, 65) == .healthy)
    for issue in [Decision.pinPort, .pinGroup, .pinRules] {
        precondition(check(uncertain, 66) == .pinChecking)
        var unsafe = healthy
        unsafe.pinnedIssue = issue
        precondition(check(unsafe, 67) == issue)
    }
    precondition(check(uncertain, 68, .tunnelDown) == .tunOff)
    precondition(check(uncertain, 69, .coreDown) == .coreStopped)
    var off = uncertain
    off.tun = false
    precondition(check(off, 70) == .tunOff)
    off.directMode = true
    precondition(check(off, 71) == .direct)
    off.clashRunning = false
    precondition(check(off, 72) == .clashClosed)
    print("PASS: transient pin rechecks, sustained timeout, shared deadline, recovery and confirmed hazards")
    precondition(localCore.decision(for: missingCore, policy: .tun, now: 0, verified: nil, evidence: .inconclusive) == .coreStopped)
    precondition(localCore.decision(for: healthy, policy: .tun, now: 1, verified: baseline, evidence: .inconclusive) == .healthy)
    for time in [2.0, 60.0, 3600.0] {
        let decision = localCore.decision(for: missingCore, policy: .tun, now: time, verified: nil, evidence: .active)
        precondition(decision == .coreChecking && !decision.shouldTerminate)
    }
    precondition(localCore.decision(for: missingCore, policy: .tun, now: 3601, verified: nil, evidence: .inconclusive) == .coreChecking)
    precondition(localCore.decision(for: missingCore, policy: .tun, now: 3646, verified: nil, evidence: .inconclusive) == .coreStopped)
    _ = localCore.decision(for: healthy, policy: .tun, now: 3647, verified: baseline, evidence: .inconclusive)
    precondition(localCore.decision(for: missingCore, policy: .tun, now: 3648, verified: nil, evidence: .tunnelDown) == .tunOff)
    _ = localCore.decision(for: healthy, policy: .tun, now: 3649, verified: baseline, evidence: .inconclusive)
    precondition(localCore.decision(for: missingCore, policy: .tun, now: 3650, verified: nil, evidence: .coreDown) == .coreStopped)
    _ = localCore.decision(for: healthy, policy: .tun, now: 3651, verified: baseline, evidence: .inconclusive)
    var clashClosed = missingCore
    clashClosed.clashRunning = false
    precondition(localCore.decision(for: clashClosed, policy: .tun, now: 3652, verified: nil, evidence: .active) == .clashClosed)
    var tunClosed = healthy
    tunClosed.tun = false
    precondition(localCore.decision(for: tunClosed, policy: .tun, now: 3653, verified: nil, evidence: .active) == .tunOff)
    precondition(Decision.coreStopped.shouldTerminate && Decision.tunOff.shouldTerminate && Decision.clashClosed.shouldTerminate)
    print("PASS: a stalled controller cannot force quit with fresh system evidence; TUN loss, Clash exit and core death still force quit")

    let clashPath = "/Applications/Clash Verge.app/Contents/MacOS/clash-verge"
    var paths: [pid_t: String] = [42: clashPath, 43: "/some/helper/clash-verge"]
    var listed: [pid_t] = [43, 42]
    let monitor = ApplicationProcessMonitor(expectedPaths: [clashPath],
        pathForPID: { paths[$0] }, listPIDs: { listed })
    precondition(monitor.isRunning() && monitor.processIdentifier == 42)
    listed = [] // A transient empty application/process list must not defeat a live cached PID.
    precondition(monitor.isRunning() && monitor.processIdentifier == 42)
    paths[42] = "/some/other/program" // PID reuse must not count as Clash.
    precondition(!monitor.isRunning() && monitor.processIdentifier == nil)
    paths[44] = clashPath
    listed = [43, 44]
    precondition(monitor.isRunning() && monitor.processIdentifier == 44)
    paths[44] = nil // A real exit must still fail closed immediately.
    precondition(!monitor.isRunning())
    let noBundle = ApplicationProcessMonitor(expectedPaths: [], pathForPID: { paths[$0] }, listPIDs: { listed })
    precondition(!noBundle.isRunning())
    guard let ownPath = executablePath(for: getpid()) else { preconditionFailure("Cannot read own kernel process path") }
    let realMonitor = ApplicationProcessMonitor(expectedPaths: [ownPath])
    precondition(realMonitor.isRunning())
    precondition(executablePath(for: -1) == nil)
    print("PASS: transient empty lists; exact executable matching; PID reuse; restart; real exit; live kernel process discovery")

    var connectivity = ConnectivityTracker(failureThreshold: 3, minimumFailureSeconds: 30)
    precondition(!connectivity.decision.shouldTerminate)
    connectivity.record(.reachable, now: 0)
    for time in [1.0, 2, 3] { connectivity.record(.confirmedFailure, now: time) }
    precondition(!connectivity.decision.shouldTerminate, "A failure count alone cannot establish a sustained outage")
    connectivity.record(.confirmedFailure, now: 31)
    precondition(connectivity.decision == .nodeUnavailable && connectivity.decision.shouldTerminate)
    connectivity.record(.inconclusive, now: 32)
    precondition(!connectivity.decision.shouldTerminate && connectivity.failures == 0)
    for time in [40.0, 50, 60] { connectivity.record(.confirmedFailure, now: time) }
    precondition(!connectivity.decision.shouldTerminate)
    connectivity.record(.reachable, now: 61)
    precondition(connectivity.decision == .healthy)
    var traffic = ClaudeTrafficTracker()
    let first = ClaudeConnections(entries: [ClaudeConnection(id: "one", download: 100, chains: ["Node", "Group"])])
    traffic.observe(first, now: 0)
    traffic.observe(first, now: 1)
    precondition(!traffic.receivedRecently(now: 1, grace: 30), "Historical counters are not proof of current activity")
    traffic.observe(ClaudeConnections(entries: [ClaudeConnection(id: "one", download: 101, chains: ["Node", "Group"])]), now: 2)
    precondition(traffic.receivedRecently(now: 3, grace: 30))
    precondition(!traffic.receivedRecently(now: 33, grace: 30))
    traffic.observe(nil, now: 34)
    precondition(!traffic.isFresh(now: 34))
    precondition(nodeTestVerdict(ControllerReply(status: 200, json: ["delay": 50])) == .reachable)
    precondition(nodeTestVerdict(ControllerReply(status: 504, json: ["message": "Request timeout"])) == .unreachable)
    precondition(nodeTestVerdict(ControllerReply(status: 404, json: ["message": "Not Found"])) == .unknown)
    precondition(nodeTestVerdict(ControllerReply(status: 503, json: nil)) == .unknown)
    precondition(nodeTestVerdict(nil) == .unknown)
    precondition(Decision.tunOff.shouldTerminate && Decision.direct.shouldTerminate && Decision.clashClosed.shouldTerminate)
    precondition(ProbeOutcome(host: "test", exitCode: 0, httpStatus: 403).reachable)
    precondition(ProbeOutcome(host: "test", exitCode: 0, httpStatus: 429).reachable)
    precondition(!ProbeOutcome(host: "test", exitCode: 28, httpStatus: 0).reachable)
    precondition(!ProbeOutcome(host: "test", exitCode: 60, httpStatus: 200).reachable)
    precondition(proxyEndpoint(["mixed-port": 7897, "socks-port": 7898])?.url == "http://127.0.0.1:7897")
    precondition(proxyEndpoint(["mixed-port": 0, "socks-port": 7898])?.url == "socks5h://127.0.0.1:7898")
    let legacy = try! JSONDecoder().decode(Settings.self, from: Data("{\"policy\":\"tun\",\"socketPath\":\"/tmp/test.sock\"}".utf8))
    precondition(legacy.connectivity.enabled && legacy.connectivity.minimumFailureSeconds == 30)
    print("PASS: duration and count required; unknown evidence resets; fresh received bytes veto; stale/unsupported telemetry is not node failure")
}

final class Guard {
    let settings: Settings
    let dryRun: Bool
    let clashMonitor = ApplicationProcessMonitor(expectedPaths: applicationExecutablePaths(bundleID: clashID))
    let worker = DispatchQueue(label: "local.claude-proxy-guard.status", qos: .utility)
    let probeWorker = DispatchQueue(label: "local.claude-proxy-guard.connectivity", qos: .utility)
    let trafficWorker = DispatchQueue(label: "local.claude-proxy-guard.claude-traffic", qos: .utility)
    let processPrefixes = claudeProcessPrefixes()
    var localCore = LocalCoreCheck()
    var traffic = ClaudeTrafficTracker()
    var latestConnections: ClaudeConnections?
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
    var reading = false
    var checkAgain = false
    var applicationGeneration = 0
    var lastVerificationDetail: String?
    var usingIndividualLookups = false
    var currentPinVerified = false
    var timer: Timer?
    var store: SCDynamicStore?
    var observers: [NSObjectProtocol] = []
    var lastDecision: Decision?
    var knownTargetPIDs = Set<pid_t>()
    // The production process always targets the exact Claude Desktop bundle ID.
    let targetID: String

    init(settings: Settings, dryRun: Bool, targetID: String = claudeID) {
        self.settings = settings
        self.dryRun = dryRun
        self.targetID = targetID
        self.connectivity = ConnectivityTracker(failureThreshold: settings.connectivity.failureThreshold,
            minimumFailureSeconds: settings.connectivity.minimumFailureSeconds)
    }

    func enforce(_ decision: Decision) {
        let apps = NSRunningApplication.runningApplications(withBundleIdentifier: targetID)
        let currentPIDs = Set(apps.map { $0.processIdentifier })
        let newlyOpened = !currentPIDs.subtracting(knownTargetPIDs).isEmpty
        knownTargetPIDs = currentPIDs
        if decision == .nodeUnavailable && newlyOpened {
            // Launch notifications can race the timer; a new PID must never
            // inherit a previous process's confirmed network outage.
            invalidateConnectivity()
            lastDecision = .connectivityChecking
            log("State=proxy-connectivity-checking reason=new-target-pid-requires-fresh-confirmation")
            return
        }
        lastDecision = decision
        guard decision.shouldTerminate else { return }
        for app in apps {
            let pid = app.processIdentifier
            if dryRun {
                log("DRY-RUN would force quit target pid=\(pid) reason=\(decision.rawValue)")
                continue
            }
            log("Force quitting target pid=\(pid) reason=\(decision.rawValue)")
            if !app.forceTerminate() && !app.isTerminated {
                log("Force quit request failed pid=\(pid); will retry on next check")
            }
        }
    }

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
        guard settings.connectivity.enabled, !trafficReading, uptimeSeconds() - lastTrafficPollAt >= 0.75 else { return }
        trafficReading = true
        lastTrafficPollAt = uptimeSeconds()
        trafficWorker.async { [self] in
            let sample = readClaudeConnections(socketPath: settings.socketPath, prefixes: processPrefixes)
            DispatchQueue.main.async { [self] in
                trafficReading = false
                let oldNodes = traffic.nodes
                traffic.observe(sample, now: uptimeSeconds())
                latestConnections = sample
                if let sample, !sample.nodes.isEmpty && sample.nodes != oldNodes { invalidateConnectivity() }
                if traffic.receivedRecently(now: uptimeSeconds(), grace: settings.connectivity.trafficGraceSeconds) {
                    if connectivity.failures > 0 { log("Connectivity failure cleared: Claude received data") }
                    connectivity.record(.reachable, now: uptimeSeconds())
                    if localDecision == .healthy { applyDecision(.healthy) }
                }
            }
        }
    }

    func applyDecision(_ decision: Decision) {
        if lastDecision != decision {
            log("State=\(decision.rawValue) policy=\(settings.policy.rawValue) clashPID=\(clashMonitor.processIdentifier ?? 0)")
        }
        enforce(decision)
    }

    func accept(_ sample: Snapshot, verified: VerifiedTUN?, evidence: TUNEvidence) {
        let now = uptimeSeconds()
        let prior = localCore.recheck
        let base = localCore.decision(for: sample, policy: settings.policy, now: now,
                                      verified: verified, evidence: evidence)
        currentPinVerified = base == .healthy && settings.policy == .tun && sample.pinnedSelection != nil
        if sample.usedIndividualLookups != usingIndividualLookups {
            usingIndividualLookups = sample.usedIndividualLookups
            log("Individual proxy lookup active=\(usingIndividualLookups) state=\(base.rawValue)")
        }
        if base == .offline && localDecision != .offline {
            log("Offline wait reason=\(sample.offlineReason ?? "network") continuing-local-checks=true")
        }
        if let detail = sample.verificationDetail {
            let window = localCore.recheck
            if detail != lastVerificationDetail || base != localDecision || window.polls.isMultiple(of: 5) && window.polls > 0 {
                let elapsed = Int(now - (window.since ?? now))
                log("Verification check=\(detail) state=\(base.rawValue) polls=\(window.polls) elapsed=\(elapsed)s")
            }
        } else if let started = prior.since {
            let outcome = (base == .healthy || base == .offline) && sample.pinnedSelection != nil ? "recovered" : "ended"
            log("Verification \(outcome) polls=\(prior.polls) elapsed=\(Int(now - started))s state=\(base.rawValue)")
        }
        lastVerificationDetail = sample.verificationDetail
        if base != localDecision || sample.proxy != currentProxy || sample.proxyMode != currentMode {
            invalidateConnectivity()
        }
        localDecision = base
        currentProxy = sample.proxy
        currentMode = sample.proxyMode
        guard base == .healthy && settings.connectivity.enabled else {
            applyDecision(base)
            return
        }
        applyDecision(networkDecision())
        if traffic.receivedRecently(now: uptimeSeconds(), grace: settings.connectivity.trafficGraceSeconds) {
            nextProbeAt = DispatchTime.now().uptimeNanoseconds + UInt64(settings.connectivity.intervalSeconds * 1_000_000_000)
            return
        }
        guard !probeReading, DispatchTime.now().uptimeNanoseconds >= nextProbeAt else { return }
        probeReading = true
        let generation = probeGeneration
        let endpoint = currentProxy
        let connections = latestConnections
        let mode = currentMode
        nextProbeAt = DispatchTime.now().uptimeNanoseconds + UInt64(settings.connectivity.intervalSeconds * 1_000_000_000)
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
        let running = clashMonitor.isRunning()
        // No polling of other applications' sockets while Claude is closed.
        let checkPin = !NSRunningApplication.runningApplications(withBundleIdentifier: targetID).isEmpty
        let generation = applicationGeneration
        let baseline = localCore.baseline
        worker.async { [self] in
            var s = checkedSnapshot(settings: settings, clashRunning: running, checkPin: checkPin)
            // A stalled controller must not mask a missing dedicated listener.
            if checkPin, s.clashRunning, let pin = settings.pinnedProxy,
               !s.coreAvailable || s.pinnedIssue == .pinUnverified,
               let peer = s.coreIdentity ?? baseline?.core, let table = listenerTable() {
                if !ownsListener(table, port: pin.port, corePID: peer.pid) {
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
                // Ignore results captured before a launch/quit notification.
                if generation == applicationGeneration {
                    accept(sample, verified: verified, evidence: evidence)
                }
                if checkAgain || generation != applicationGeneration {
                    checkAgain = false
                    check()
                }
            }
        }
    }

    func start() {
        let center = NSWorkspace.shared.notificationCenter
        for event in [NSWorkspace.didLaunchApplicationNotification, NSWorkspace.didTerminateApplicationNotification] {
            observers.append(center.addObserver(forName: event, object: nil, queue: .main) { [weak self] note in
                guard let self else { return }
                if let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
                   app.bundleIdentifier == clashID {
                    self.applicationGeneration += 1
                    self.invalidateConnectivity()
                    if event == NSWorkspace.didTerminateApplicationNotification, !self.clashMonitor.isRunning() {
                        self.localCore = LocalCoreCheck()
                        log("Clash Verge quit event confirmed by kernel process check")
                        self.enforce(.clashClosed)
                    }
                }
                if let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
                   app.bundleIdentifier == self.targetID {
                    // A reopened app must not be killed using a cached outage.
                    self.applicationGeneration += 1
                    self.localCore = LocalCoreCheck()
                    self.lastVerificationDetail = nil
                    self.invalidateConnectivity()
                }
                self.check()
            })
        }
        observers.append(center.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            self?.invalidateConnectivity()
            self?.check()
        })
        var context = SCDynamicStoreContext(version: 0,
            info: Unmanaged.passUnretained(self).toOpaque(), retain: nil, release: nil, copyDescription: nil)
        store = SCDynamicStoreCreate(nil, "ClaudeProxyGuard" as CFString, { _, _, info in
            guard let info else { return }
            Unmanaged<Guard>.fromOpaque(info).takeUnretainedValue().check()
        }, &context)
        if let store {
            let keys = ["State:/Network/Global/Proxies", "State:/Network/Global/IPv4", "State:/Network/Global/IPv6"] as CFArray
            let patterns = ["State:/Network/Service/.*/Proxies"] as CFArray
            if SCDynamicStoreSetNotificationKeys(store, keys, patterns),
               let source = SCDynamicStoreCreateRunLoopSource(nil, store, 0) {
                CFRunLoopAddSource(CFRunLoopGetMain(), source, .commonModes)
            }
        }
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in self?.check() }
        log("Started version=\(guardVersion) policy=\(settings.policy.rawValue) dryRun=\(dryRun) connectivity=\(settings.connectivity.enabled) minimumConfirmedFailure=\(settings.connectivity.minimumFailureSeconds)s trafficGrace=\(settings.connectivity.trafficGraceSeconds)s failureThreshold=\(settings.connectivity.failureThreshold)")
        check()
        RunLoop.main.run()
    }
}

let args = Array(CommandLine.arguments.dropFirst())
if args.contains("--version") { print("Claude TUN Guard \(guardVersion)"); exit(0) }
if args.contains("--self-test") {
    selfTest()
    exit(0)
}
var settings = Settings()
if let index = args.firstIndex(of: "--config"), args.indices.contains(index + 1) {
    do { settings = try JSONDecoder().decode(Settings.self, from: Data(contentsOf: URL(fileURLWithPath: args[index + 1]))) }
    catch { fputs("Cannot read guard configuration: \(error)\n", stderr); exit(1) }
}
if args.contains("--status") {
    let monitor = ApplicationProcessMonitor(expectedPaths: applicationExecutablePaths(bundleID: clashID))
    let s = checkedSnapshot(settings: settings, clashRunning: monitor.isRunning(), checkPin: true)
    let base = decide(s, policy: settings.policy)
    var traffic = ClaudeTrafficTracker()
    if settings.connectivity.enabled {
        traffic.observe(readClaudeConnections(socketPath: settings.socketPath, prefixes: claudeProcessPrefixes()), now: uptimeSeconds())
    }
    let probe = base == .healthy && settings.connectivity.enabled ? probeConnectivity(endpoint: s.proxy, options: settings.connectivity) : nil
    let assessment = probe?.reachable == false ? confirmClaudeNodes(settings: settings,
        connections: readClaudeConnections(socketPath: settings.socketPath, prefixes: claudeProcessPrefixes()), mode: s.proxyMode) : nil
    if settings.connectivity.enabled {
        traffic.observe(readClaudeConnections(socketPath: settings.socketPath, prefixes: claudeProcessPrefixes()), now: uptimeSeconds())
    }
    let recentReceive = traffic.receivedRecently(now: uptimeSeconds(), grace: settings.connectivity.trafficGraceSeconds)
    let connected = probe?.reachable == true || assessment?.verdict == .reachable || recentReceive
    // A standalone status sample cannot satisfy the runtime count/time window.
    var decision = base == .healthy && settings.connectivity.enabled && !connected ? Decision.connectivityChecking : base
    if base == .pinUnverified { decision = .pinChecking }
    if base == .healthy && settings.policy == .tun && s.pinnedSelection != nil && s.offlineReason != nil {
        decision = .offline
    }
    var report: [String: Any] = ["policy": settings.policy.rawValue,
        "clashRunning": s.clashRunning, "coreAvailable": s.coreAvailable,
        "directMode": s.directMode, "systemProxy": s.systemProxy, "tun": s.tun,
        "tunDevice": s.tunDevice ?? "", "corePeerPID": s.coreIdentity?.pid ?? 0,
        "claudeRunning": !NSRunningApplication.runningApplications(withBundleIdentifier: claudeID).isEmpty,
        "decision": decision.rawValue, "localDecision": base.rawValue,
        "version": guardVersion, "clashPID": monitor.processIdentifier ?? 0,
        "clashDetection": "kernel-executable-path", "connectivityEnabled": settings.connectivity.enabled,
        "failureThreshold": settings.connectivity.failureThreshold,
        "minimumConfirmedFailureSeconds": settings.connectivity.minimumFailureSeconds,
        "recentClaudeReceive": recentReceive,
        "nodeConfirmation": assessment?.verdict.rawValue ?? (probe?.reachable == true ? "not-needed" : "not-sampled"),
        "connectivitySampleOnly": true]
    if let pin = settings.pinnedProxy {
        report["offlineReason"] = s.offlineReason
        report["individualProxyLookups"] = s.usedIndividualLookups
        report["recheckMinimumSeconds"] = PinRecheck.minimumSeconds
        report["recheckMinimumPolls"] = PinRecheck.minimumPolls
        report["verificationDetail"] = s.verificationDetail
        report["pinnedPort"] = pin.port
        report["pinnedGroup"] = pin.group
        report["pinnedSelection"] = s.pinnedSelection ?? "not-verified"
        report["pinnedCheck"] = s.pinnedIssue?.rawValue ?? (s.pinnedSelection == nil ? "not-verified" : "ok")
    }
    if let probe {
        report["proxyReachable"] = connected
        report["websiteReachable"] = probe.reachable
        report["probeResults"] = probe.outcomes.map { ["host": $0.host, "curlExit": $0.exitCode, "httpStatus": $0.httpStatus] as [String: Any] }
    }
    let data = try JSONSerialization.data(withJSONObject: report, options: [.sortedKeys, .prettyPrinted])
    print(String(decoding: data, as: UTF8.self))
    exit(0)
}
// Isolated termination test: only the bundled, purpose-built fixture can be targeted.
if args.contains("--test-quit-fixture") || args.contains("--test-watch-fixture") {
    let fixture = "local.claude-proxy-guard.testfixture"
    let apps = NSRunningApplication.runningApplications(withBundleIdentifier: fixture)
    guard apps.count == 1, let app = apps.first,
          app.executableURL?.path.hasSuffix("/Guard Test Fixture.app/Contents/MacOS/GuardTestFixture") == true
    else { fputs("Expected one isolated guard fixture\n", stderr); exit(1) }
    let guardProcess = Guard(settings: settings, dryRun: false, targetID: fixture)
    if args.contains("--test-watch-fixture") { guardProcess.start(); exit(0) }
    let tunOn = Snapshot(clashRunning: true, coreAvailable: true, directMode: false, systemProxy: false, tun: true)
    guardProcess.enforce(decide(tunOn, policy: .tun))
    precondition(!app.isTerminated, "TUN-active fixture must keep running")
    var link = ConnectivityTracker(failureThreshold: 3, minimumFailureSeconds: 30)
    link.record(.reachable, now: 0)
    for time in [1.0, 2] {
        link.record(.confirmedFailure, now: time)
        guardProcess.enforce(link.decision)
        precondition(!app.isTerminated, "Short connectivity interruptions must keep the fixture running")
    }
    link.record(.confirmedFailure, now: 31)
    guardProcess.enforce(link.decision)
    let deadline = Date().addingTimeInterval(3)
    while !app.isTerminated && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.05)) }
    guard app.isTerminated else { fputs("Fixture failed to quit\n", stderr); exit(1) }
    print("PASS: fixture kept running through two failures; third failure force quit only the isolated fixture")
    exit(0)
}
let guardProcess = Guard(settings: settings, dryRun: args.contains("--dry-run"))
guardProcess.start()
