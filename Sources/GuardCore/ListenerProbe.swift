import Darwin
import Foundation

let pinnedInboundName = "claude-pinned-local"

/// The controller does not expose listeners in /configs. Put the binding in
/// /rules and verify the live listener actually uses those rules. A forced
/// listener proxy skips the entire rule table, even when the owner PID matches.
enum ListenerProbe {
    enum Result: String { case verified, direct, mismatch, unverified }

    static let payload = "((InName,\(pinnedInboundName)) && (IPCIDR,127.0.0.1/32))"

    static func hasBinding(_ rules: [[String: Any]], group: String, noticeOnlyNames: Set<String> = []) -> Bool {
        let expected = [("AND", payload, "REJECT-DROP"), ("InName", pinnedInboundName, group),
                        ("InName", pinnedInboundName, "REJECT")]
        // Preflight and --status check the full prefix. In the daemon, a leading
        // rule specific to a browser must not start a Desktop/CLI countdown.
        let applicable = rules.drop { rule in
            guard rule["type"] as? String == "ProcessName", let name = rule["payload"] as? String else { return false }
            return noticeOnlyNames.contains(name.lowercased())
        }
        guard applicable.count >= expected.count else { return false }
        return zip(applicable, expected).allSatisfy { rule, match in
            rule["type"] as? String == match.0 && rule["payload"] as? String == match.1 &&
            rule["proxy"] as? String == match.2 && (rule["extra"] as? [String: Any])?["disabled"] as? Bool != true
        }
    }

    static func evidence(_ rows: [[String: Any]], inbound: Int, source: Int, destination: Int) -> Result {
        for row in rows {
            guard let metadata = row["metadata"] as? [String: Any],
                  metadata["network"] as? String == "tcp",
                  metadata["sourceIP"] as? String == "127.0.0.1", metadata["sourcePort"] as? String == String(source),
                  metadata["inboundIP"] as? String == "127.0.0.1", metadata["inboundPort"] as? String == String(inbound),
                  metadata["destinationIP"] as? String == "127.0.0.1", metadata["destinationPort"] as? String == String(destination)
            else { continue }
            let chain = row["chains"] as? [String]
            if metadata["specialProxy"] as? String == "DIRECT" || chain?.contains("DIRECT") == true { return .direct }
            guard metadata["inboundName"] as? String == pinnedInboundName,
                  metadata["specialProxy"] as? String == "", metadata["specialRules"] as? String == "",
                  row["rule"] as? String == "AND", row["rulePayload"] as? String == payload,
                  chain == ["REJECT-DROP"] else { return .mismatch }
            return .verified
        }
        return .unverified
    }

    private static func address<T>(_ port: Int, _ body: (UnsafeMutablePointer<sockaddr>, socklen_t) -> T) -> T {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        addr.sin_port = UInt16(port).bigEndian
        return withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
    }

    private static func port(of fd: Int32) -> Int? {
        address(0) { addr, size in
            var length = size
            guard getsockname(fd, addr, &length) == 0 else { return nil }
            return addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { Int($0.pointee.sin_port.bigEndian) }
        }
    }

    /// No hostname, credentials or application payload. The target is a fresh
    /// socket owned by Guard, never another local service. A correct template
    /// drops this connection inside Mihomo before any outbound dial.
    static func check(port inbound: Int, socketPath: String, peer: CoreIdentity) -> Result {
        let sink = socket(AF_INET, SOCK_STREAM, 0)
        guard sink >= 0 else { return .unverified }
        defer { close(sink) }
        guard address(0, { bind(sink, $0, $1) }) == 0, listen(sink, 1) == 0, let target = port(of: sink) else { return .unverified }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return .unverified }
        defer { close(fd) }
        let deadline = DispatchTime.now().uptimeNanoseconds + 450_000_000
        var one: Int32 = 1
        guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0,
              setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout.size(ofValue: one))) == 0,
              address(inbound, { connect(fd, $0, $1) }) == 0 || errno == EINPROGRESS,
              waitForIO(fd, events: Int16(POLLOUT), deadline: deadline), let source = port(of: fd)
        else { return .unverified }
        let dest = "127.0.0.1:\(target)"
        let request = Data("CONNECT \(dest) HTTP/1.1\r\nHost: \(dest)\r\n\r\n".utf8)
        guard request.withUnsafeBytes({ send(fd, $0.baseAddress!, $0.count, 0) }) == request.count,
              waitForIO(fd, events: Int16(POLLIN), deadline: deadline) else { return .unverified }
        var incoming = pollfd(fd: sink, events: Int16(POLLIN), revents: 0)
        for delay: useconds_t in [0, 15_000, 40_000, 80_000, 120_000] {
            usleep(delay)
            if poll(&incoming, 1, 0) > 0 && incoming.revents & Int16(POLLIN) != 0 { return .direct }
            let now = DispatchTime.now().uptimeNanoseconds
            guard now < deadline else { break }
            var detail: String?
            guard let response = readFromCore("/connections", socketPath: socketPath, peer: peer,
                                              timeout: Double(deadline - now) / 1e9, detail: &detail) else { break }
            let rows = response["connections"] as? [[String: Any]] ?? []
            let result = evidence(rows, inbound: inbound, source: source, destination: target)
            if result != .unverified { return result }
        }
        return .unverified
    }
}
