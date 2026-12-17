import Foundation

/// UNUserNotificationCenter needs an app bundle, which a launch agent binary does
/// not have. The message is passed as an argument, never as script source.
final class Notifier {
    static let title = "Claude-Guard"
    private let queue = DispatchQueue(label: "local.claude-proxy-guard.notify", qos: .utility)
    private let deliver: (String) -> Void

    init(deliver: @escaping (String) -> Void = Notifier.runScript) { self.deliver = deliver }

    func post(_ message: String) {
        queue.async { [deliver] in deliver(message) }
    }

    static func arguments(_ message: String) -> [String] {
        ["-e", "on run argv", "-e", "display notification (item 1 of argv) with title (item 2 of argv)", "-e", "end run", message, title]
    }

    private static func runScript(_ message: String) {
        let process = Process()
        let complete = DispatchSemaphore(value: 0)
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = arguments(message)
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        process.terminationHandler = { _ in complete.signal() }
        do { try process.run() } catch { return }
        if complete.wait(timeout: .now() + 5) == .timedOut, process.isRunning { process.terminate() }
    }
}
