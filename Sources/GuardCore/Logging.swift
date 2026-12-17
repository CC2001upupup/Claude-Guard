import Darwin
import Foundation

/// Writes to a size-limited file that the guard rotates itself. launchd keeps
/// stdout open across rotations, so stdout.log is left for crash output only.
final class GuardLogger {
    private let lock = NSLock()
    private let path: String?
    private var limits: LogSettings
    private var descriptor: Int32 = -1
    private var size = 0
    private let formatter: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.timeZone = .autoupdatingCurrent
        return formatter
    }()

    /// A nil path logs to standard output.
    init(path: String?, limits: LogSettings = LogSettings()) {
        self.path = path
        self.limits = limits
    }

    deinit { if descriptor >= 0 { close(descriptor) } }

    func update(limits: LogSettings) {
        lock.lock()
        defer { lock.unlock() }
        self.limits = limits
    }

    func write(_ message: String, date: Date = Date()) {
        lock.lock()
        defer { lock.unlock() }
        let line = Array("\(formatter.string(from: date)) \(message)\n".utf8)
        guard let path else {
            FileHandle.standardOutput.write(Data(line))
            return
        }
        if descriptor >= 0 && size + line.count > limits.maxBytes { rotate(path) }
        if descriptor < 0 { open(path) }
        if descriptor >= 0 && size + line.count > limits.maxBytes && size > 0 {
            rotate(path)
            open(path)
        }
        guard descriptor >= 0, Darwin.write(descriptor, line, line.count) == line.count else {
            FileHandle.standardError.write(Data(line))
            return
        }
        size += line.count
    }

    private func open(_ path: String) {
        // O_NOFOLLOW: never write through a link planted at the log path.
        descriptor = Darwin.open(path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        var info = stat()
        size = descriptor >= 0 && fstat(descriptor, &info) == 0 ? Int(info.st_size) : 0
    }

    /// guard.log -> guard.log.1 -> ... -> guard.log.N, dropping the oldest.
    private func rotate(_ path: String) {
        close(descriptor)
        descriptor = -1
        size = 0
        unlink("\(path).\(limits.keepFiles)")
        for index in stride(from: limits.keepFiles - 1, through: 1, by: -1) {
            rename("\(path).\(index)", "\(path).\(index + 1)")
        }
        rename(path, "\(path).1")
    }
}
