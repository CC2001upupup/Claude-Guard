import Darwin
import Foundation

/// Reports routing and interface changes from the kernel's routing socket, which
/// needs no privileges. It only brings the next check forward: SCDynamicStore
/// and the one-second timer keep working if the socket is unavailable.
final class RouteMonitor {
    static let minimumInterval = 0.25
    private var source: DispatchSourceRead?
    private var lastFiredAt = -Double.infinity
    private var scheduled = false
    private let onChange: () -> Void

    init(onChange: @escaping () -> Void) { self.onChange = onChange }
    deinit { source?.cancel() }

    @discardableResult
    func start(open: () -> Int32 = { socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC) }) -> Bool {
        let fd = open()
        guard fd >= 0 else { return false }
        guard fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) == 0 else { close(fd); return false }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .main)
        source.setEventHandler { [weak self] in
            var buffer = [UInt8](repeating: 0, count: 4096), relevant = false, closed = false
            while true {
                let count = read(fd, &buffer, buffer.count)
                if count > 0 { relevant = Self.isRelevant(Array(buffer.prefix(count))) || relevant; continue }
                if count < 0 && errno == EINTR { continue }
                // Lost messages (ENOBUFS) may have included an important one.
                if count < 0 && errno == ENOBUFS { relevant = true; continue }
                closed = count == 0 || errno != EAGAIN
                break
            }
            if closed { self?.source?.cancel(); self?.source = nil }
            if relevant { self?.changed() }
        }
        source.setCancelHandler { close(fd) }
        self.source = source
        source.resume()
        return true
    }

    /// Every routing message starts with a 16-bit length, a version and a type.
    /// RTM_GET is excluded: Guard's own route lookups would trigger themselves.
    static func isRelevant(_ message: [UInt8]) -> Bool {
        guard message.count >= 4, Int(message[0]) | Int(message[1]) << 8 <= message.count,
              Int32(message[2]) == RTM_VERSION else { return false }
        return [RTM_ADD, RTM_DELETE, RTM_CHANGE, RTM_NEWADDR, RTM_DELADDR, RTM_IFINFO].contains(Int32(message[3]))
    }

    /// Fires at once, then at most once per interval with a trailing call.
    func changed() {
        guard !scheduled else { return }
        let wait = lastFiredAt + Self.minimumInterval - uptimeSeconds()
        guard wait > 0 else { fire(); return }
        scheduled = true
        DispatchQueue.main.asyncAfter(deadline: .now() + wait) { [weak self] in
            self?.scheduled = false
            self?.fire()
        }
    }

    private func fire() {
        lastFiredAt = uptimeSeconds()
        onChange()
    }
}
