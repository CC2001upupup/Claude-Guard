import Darwin
import Foundation

// Checks who owns the listening socket without proxy requests or DNS lookups.
// In service mode the core runs as root, so lsof may hide its descriptors.

/// Parses `netstat -anv`. The port must be bound once, on loopback, by the core.
/// The pid column moves between macOS releases (newer ones also print it as
/// `process:pid`), so its position is read from the header when there is one.
func ownsListener(_ listing: String, port: Int, corePID: pid_t) -> Bool {
    var pidColumn = 10
    var found = false
    for row in listing.split(separator: "\n") {
        let fields = row.split(whereSeparator: { $0.isWhitespace }).map(String.init)
        if fields.first == "Proto" {
            // "Local Address" and "Foreign Address" are one column each in the rows.
            var header: [String] = []
            for field in fields {
                if field == "Address", let last = header.last, ["Local", "Foreign"].contains(last) { continue }
                header.append(field)
            }
            if let index = header.firstIndex(where: { $0 == "pid" || $0.hasSuffix(":pid") }) { pidColumn = index }
            continue
        }
        guard fields.count > max(pidColumn, 5), ["tcp4", "tcp46"].contains(fields[0]), fields[5] == "LISTEN" else { continue }
        guard fields[3].hasSuffix(".\(port)") else { continue }
        let owner = fields[pidColumn].split(separator: ":").last.flatMap { Int32($0) }
        guard fields[3] == "127.0.0.1.\(port)", owner == corePID, !found else { return false }
        found = true
    }
    return found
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

struct TCPListener: Equatable {
    var port: Int
    /// Dotted IPv4 address; nil for a socket that accepts IPv6 only.
    var address: String?
    var pid: pid_t
}

/// Parses `net.inet.tcp.pcblist_n`, the table that netstat itself prints. The
/// record layout is private to macOS, so any unexpected size or order returns
/// nil and the caller falls back to netstat.
func parseListeners(_ data: [UInt8]) -> [TCPListener]? {
    func u32(_ offset: Int) -> Int { (0..<4).reduce(0) { $0 | Int(data[offset + $1]) << (8 * $1) } }
    let header = 24, socketKind = 0x001, pcbKind = 0x010, tcpKind = 0x020
    let sizes = [socketKind: 80, pcbKind: 104, tcpKind: 40]
    guard data.count >= 2 * header, u32(0) == header else { return nil }
    var offset = header, records = 0
    var pcb: Int?, socket: Int?
    var result: [TCPListener] = []
    while true {
        guard offset + 8 <= data.count else { return nil }
        let length = u32(offset), kind = u32(offset + 4)
        // The table ends with a copy of the header, which is shorter than any record.
        if length == header {
            guard pcb == nil, offset + header <= data.count else { return nil }
            return records > 0 ? result : nil
        }
        guard length > header, offset + length <= data.count else { return nil }
        if let minimum = sizes[kind], length < minimum { return nil }
        switch kind {
        case pcbKind:
            guard pcb == nil else { return nil }
            (pcb, socket) = (offset, nil)
        case socketKind:
            guard pcb != nil, socket == nil else { return nil }
            socket = offset
        case tcpKind:
            guard let pcbOffset = pcb, let socketOffset = socket else { return nil }
            records += 1
            if u32(offset + 36) == 1 { // TCPS_LISTEN
                let port = Int(data[pcbOffset + 18]) << 8 | Int(data[pcbOffset + 19])
                let acceptsIPv4 = data[pcbOffset + 44] & 1 != 0
                let address = data[(pcbOffset + 76)..<(pcbOffset + 80)].map(String.init).joined(separator: ".")
                result.append(TCPListener(port: port, address: acceptsIPv4 ? address : nil, pid: pid_t(truncatingIfNeeded: u32(socketOffset + 68))))
            }
            pcb = nil
        default: break
        }
        offset += (length + 7) & ~7
    }
}

func kernelListeners() -> [TCPListener]? {
    let name = "net.inet.tcp.pcblist_n"
    for _ in 0..<2 {
        var size = 0
        guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 0 else { return nil }
        size += size / 8 + 4096 // new connections may appear between the two calls
        var buffer = [UInt8](repeating: 0, count: size)
        if sysctlbyname(name, &buffer, &size, nil, 0) == 0 { return parseListeners(Array(buffer.prefix(size))) }
        guard errno == ENOMEM else { return nil }
    }
    return nil
}

/// nil means that neither source could be read.
func ownsListener(port: Int, corePID: pid_t, kernel: () -> [TCPListener]? = kernelListeners,
                  netstat: () -> String? = listenerTable) -> Bool? {
    if let listeners = kernel() {
        let matches = listeners.filter { $0.port == port && $0.address != nil }
        return matches == [TCPListener(port: port, address: "127.0.0.1", pid: corePID)]
    }
    return netstat().map { ownsListener($0, port: port, corePID: corePID) }
}

/// Reuse ownership only inside the configured interval. The binding is checked independently.
final class ListenerCache {
    private var port = 0
    private var core: CoreIdentity?
    private var verifiedAt = -Double.infinity
    private let lookup: (Int, pid_t) -> Bool?

    init(lookup: @escaping (Int, pid_t) -> Bool? = { ownsListener(port: $0, corePID: $1) }) { self.lookup = lookup }

    /// nil means the table could not be read.
    func owns(port: Int, core: CoreIdentity, now: Double, interval: Double, force: Bool) -> Bool? {
        if !force, self.port == port, self.core == core, now >= verifiedAt, now - verifiedAt < interval { return true }
        invalidate()
        guard let owned = lookup(port, core.pid) else { return nil }
        guard owned else { return false }
        (self.port, self.core, verifiedAt) = (port, core, now)
        return true
    }

    func invalidate() { core = nil }
}
