import AppKit
import Darwin
import Foundation

let clashID = "io.github.clash-verge-rev.clash-verge-rev"
let claudeID = "com.anthropic.claudefordesktop"

func expandHome(_ path: String) -> String {
    path.hasPrefix("~/") ? NSHomeDirectory() + path.dropFirst(1) : path
}

/// Shell-style match in which `*` also crosses `/`.
func globMatches(_ pattern: String, _ value: String) -> Bool {
    fnmatch(pattern, value, FNM_NOESCAPE) == 0
}

func executablePath(for pid: pid_t) -> String? {
    // Signal 0 only checks existence/permission; it never signals the process.
    guard pid > 0, kill(pid, 0) == 0 else { return nil }
    return kernelExecutablePath(pid)
}

func kernelExecutablePath(_ pid: pid_t) -> String? {
    guard pid > 0 else { return nil }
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

/// Processes of the current user. Guard scans every second, and asking the
/// kernel for these only avoids a lookup for each system process.
func userProcessIDs() -> [pid_t] {
    let type = UInt32(PROC_UID_ONLY), user = getuid()
    let stride = MemoryLayout<pid_t>.stride
    let needed = Int(proc_listpids(type, user, nil, 0))
    guard needed > 0 else { return allProcessIDs() }
    var pids = [pid_t](repeating: 0, count: needed / stride + 128)
    let bytes = pids.withUnsafeMutableBytes { proc_listpids(type, user, $0.baseAddress, Int32($0.count)) }
    guard bytes > 0 else { return allProcessIDs() }
    return Array(pids.prefix(Int(bytes) / stride)).filter { $0 > 0 }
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


/// Real user ID that owns a process, or nil if macOS withholds it.
func processOwner(_ pid: pid_t) -> uid_t? {
    var info = proc_bsdshortinfo()
    let size = Int32(MemoryLayout<proc_bsdshortinfo>.size)
    guard proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, size) == size else { return nil }
    return info.pbsi_uid
}

/// Arguments from KERN_PROCARGS2 (argc, executable path, padding, argv...).
func processArguments(_ pid: pid_t) -> [String]? {
    var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
    var size = 0
    guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4 else { return nil }
    var buffer = [UInt8](repeating: 0, count: size)
    guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0 else { return nil }
    return parseProcessArguments(Array(buffer.prefix(size)))
}

func parseProcessArguments(_ buffer: [UInt8]) -> [String]? {
    guard buffer.count > 4 else { return nil }
    let count = buffer.prefix(4).enumerated().reduce(0) { $0 | Int($1.element) << (8 * $1.offset) }
    guard var index = buffer[4...].firstIndex(of: 0) else { return nil }
    while index < buffer.count, buffer[index] == 0 { index += 1 }
    var result: [String] = []
    // Stop at argc: what follows is the environment, which is never read.
    while result.count < count, index < buffer.count {
        guard let end = buffer[index...].firstIndex(of: 0) else { return nil }
        result.append(String(decoding: buffer[index..<end], as: UTF8.self))
        index = end + 1
    }
    return result.count == count ? result : nil
}
