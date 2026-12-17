import Darwin
import Foundation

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
                       recordPeer: ((pid_t) -> Void)? = nil, recordRefusal: (() -> Void)? = nil) -> ControllerReply? {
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
        if errno == ENOENT || errno == ECONNREFUSED { recordRefusal?() }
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
// Record which local check failed, without logging controller data or credentials.
func readControl(_ path: String, socketPath: String, detail: inout String?, timeout: Double = 0.7,
                 recordPeer: ((pid_t) -> Void)? = nil, recordRefusal: (() -> Void)? = nil) -> [String: Any]? {
    let started = uptimeSeconds()
    guard let reply = controllerRequest(socketPath: socketPath, path: path, timeout: timeout,
                                        recordPeer: recordPeer, recordRefusal: recordRefusal) else {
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

