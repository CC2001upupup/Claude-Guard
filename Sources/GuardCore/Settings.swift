import Foundation

/// The only list of Claude domains in the project. Rule verification, traffic
/// attribution and browser detection all read `Settings.protectedDomains`.
let defaultProtectedDomains = [
    "claude.ai", "claude.com", "anthropic.com", "anthropic.ai",
    "claudeusercontent.com", "claudemcpcontent.com", "claudemcpclient.com",
    "claude.app", "claude.dev", "clau.de"
]

func isProtectedHost(_ host: String, domains: [String]) -> Bool {
    let host = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
    return domains.contains { host == $0 || host.hasSuffix("." + $0) }
}

struct ConfigurationError: Error, CustomStringConvertible, Equatable {
    let description: String
    init(_ description: String) { self.description = description }
}

private func require(_ condition: Bool, _ message: String) throws {
    if !condition { throw ConfigurationError(message) }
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

enum GroupType: String, Codable { case selector = "Selector", urlTest = "URLTest", fallback = "Fallback" }

/// Node types as Mihomo's controller names them. Direct, Reject, Pass, Dns and
/// nested groups are deliberately absent: they can never be a protected exit.
let supportedNodeTypes: Set<String> = [
    "Vless", "Vmess", "Trojan", "Shadowsocks", "ShadowsocksR", "Hysteria", "Hysteria2",
    "Tuic", "WireGuard", "AnyTLS", "Snell", "Ssh", "Mieru"
]

struct PinnedProxy: Codable, Equatable {
    var port: Int
    var group: String
    var allowedNodes: [String]
    var allowedNodeTypes: [String] = ["Vless"]
    var allowedGroupTypes: [GroupType] = [.selector]
    var allowDialerProxy = false

    enum CodingKeys: String, CodingKey {
        case port, group, allowedNodes, nodeType, allowedNodeTypes, allowedGroupTypes, allowDialerProxy
    }

    init(port: Int, group: String, allowedNodes: [String], allowedNodeTypes: [String] = ["Vless"],
         allowedGroupTypes: [GroupType] = [.selector], allowDialerProxy: Bool = false) {
        self.port = port
        self.group = group
        self.allowedNodes = allowedNodes
        self.allowedNodeTypes = allowedNodeTypes
        self.allowedGroupTypes = allowedGroupTypes
        self.allowDialerProxy = allowDialerProxy
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        port = try c.decode(Int.self, forKey: .port)
        group = try c.decode(String.self, forKey: .group)
        allowedNodes = try c.decode([String].self, forKey: .allowedNodes)
        // 1.2.0 files have a single `nodeType`; it seeds the list when present.
        let legacy = try c.decodeIfPresent(String.self, forKey: .nodeType)
        allowedNodeTypes = try c.decodeIfPresent([String].self, forKey: .allowedNodeTypes) ?? legacy.map { [$0] } ?? allowedNodeTypes
        allowedGroupTypes = try c.decodeIfPresent([GroupType].self, forKey: .allowedGroupTypes) ?? allowedGroupTypes
        allowDialerProxy = try c.decodeIfPresent(Bool.self, forKey: .allowDialerProxy) ?? allowDialerProxy
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(port, forKey: .port)
        try c.encode(group, forKey: .group)
        try c.encode(allowedNodes, forKey: .allowedNodes)
        try c.encode(allowedNodeTypes, forKey: .allowedNodeTypes)
        try c.encode(allowedGroupTypes, forKey: .allowedGroupTypes)
        try c.encode(allowDialerProxy, forKey: .allowDialerProxy)
    }

    func validate() throws {
        try require((1...65535).contains(port), "pinnedProxy.port 必须在 1–65535 之间")
        try require(!group.isEmpty && !["DIRECT", "REJECT", "REJECT-DROP", "PASS", "GLOBAL"].contains(group),
                    "pinnedProxy.group 必须是专用策略组的名称")
        try require(!allowedNodes.isEmpty && allowedNodes.allSatisfy { !$0.isEmpty && $0 != "DIRECT" },
                    "pinnedProxy.allowedNodes 不能为空，也不能包含 DIRECT")
        try require(!allowedNodeTypes.isEmpty, "pinnedProxy.allowedNodeTypes 不能为空")
        for type in allowedNodeTypes {
            try require(supportedNodeTypes.contains(type),
                        "pinnedProxy.allowedNodeTypes 不支持 \(type)，可用值：\(supportedNodeTypes.sorted().joined(separator: ", "))")
        }
        try require(!allowedGroupTypes.isEmpty, "pinnedProxy.allowedGroupTypes 不能为空")
    }
}

struct Thresholds: Codable, Equatable {
    var recheckSeconds = 30.0
    var recheckPolls = 3
    var coreGraceSeconds = 45.0
    var listenerRecheckSeconds = 1.0

    init() {}
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        recheckSeconds = try c.decodeIfPresent(Double.self, forKey: .recheckSeconds) ?? recheckSeconds
        recheckPolls = try c.decodeIfPresent(Int.self, forKey: .recheckPolls) ?? recheckPolls
        coreGraceSeconds = try c.decodeIfPresent(Double.self, forKey: .coreGraceSeconds) ?? coreGraceSeconds
        listenerRecheckSeconds = try c.decodeIfPresent(Double.self, forKey: .listenerRecheckSeconds) ?? listenerRecheckSeconds
    }

    func validate() throws {
        try require((5...300).contains(recheckSeconds), "thresholds.recheckSeconds 必须在 5–300 之间")
        try require((2...60).contains(recheckPolls), "thresholds.recheckPolls 必须在 2–60 之间")
        try require((5...300).contains(coreGraceSeconds), "thresholds.coreGraceSeconds 必须在 5–300 之间")
        try require((1...60).contains(listenerRecheckSeconds), "thresholds.listenerRecheckSeconds 必须在 1–60 之间")
    }
}

enum ActionMode: String, Codable { case enforce, alertOnly = "alert-only" }

struct ActionSettings: Codable {
    /// A file without this key, such as one from 1.2.0, keeps quitting Claude.
    var mode: ActionMode = .enforce
    var countdownSeconds = 10.0
    var notifications = true
    var reminderSeconds = 60.0
    var cliKillGraceSeconds = 3.0

    init(mode: ActionMode = .enforce) { self.mode = mode }
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mode = try c.decodeIfPresent(ActionMode.self, forKey: .mode) ?? mode
        countdownSeconds = try c.decodeIfPresent(Double.self, forKey: .countdownSeconds) ?? countdownSeconds
        notifications = try c.decodeIfPresent(Bool.self, forKey: .notifications) ?? notifications
        reminderSeconds = try c.decodeIfPresent(Double.self, forKey: .reminderSeconds) ?? reminderSeconds
        cliKillGraceSeconds = try c.decodeIfPresent(Double.self, forKey: .cliKillGraceSeconds) ?? cliKillGraceSeconds
    }

    func validate() throws {
        try require((0...120).contains(countdownSeconds), "action.countdownSeconds 必须在 0–120 之间")
        try require((10...3600).contains(reminderSeconds), "action.reminderSeconds 必须在 10–3600 之间")
        try require((0.5...30).contains(cliKillGraceSeconds), "action.cliKillGraceSeconds 必须在 0.5–30 之间")
    }
}

struct TargetSettings: Codable {
    struct Desktop: Codable {
        var enabled = true
        init() {}
        init(from decoder: Decoder) throws {
            enabled = try decoder.container(keyedBy: CodingKeys.self).decodeIfPresent(Bool.self, forKey: .enabled) ?? enabled
        }
    }
    struct CLI: Codable {
        var enabled = true
        /// Glob patterns over the kernel's executable path; `*` also crosses `/`.
        var pathPatterns = [
            "~/.local/bin/claude",
            "~/.local/share/claude/versions/*",
            "/opt/homebrew/bin/claude",
            "/opt/homebrew/Caskroom/claude-code*/claude",
            "/usr/local/bin/claude",
            "/usr/local/Caskroom/claude-code*/claude",
            "~/Library/Application Support/Claude/claude-code*/claude"
        ]
        /// A `node` process is Claude Code only if its entry script ends in one of these paths.
        var nodeScriptMarkers = ["@anthropic-ai/claude-code/cli.js"]
        init() {}
        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? enabled
            pathPatterns = try c.decodeIfPresent([String].self, forKey: .pathPatterns) ?? pathPatterns
            nodeScriptMarkers = try c.decodeIfPresent([String].self, forKey: .nodeScriptMarkers) ?? nodeScriptMarkers
        }
    }
    struct Browsers: Codable {
        var enabled = true
        var pathPatterns = [
            "*/Safari.app/*", "*/com.apple.WebKit.Networking*", "*/Google Chrome*.app/*", "*/Chromium.app/*",
            "*/Microsoft Edge*.app/*", "*/Firefox*.app/*", "*/Arc.app/*", "*/Brave Browser*.app/*",
            "*/Vivaldi.app/*", "*/Opera*.app/*", "*/Dia.app/*", "*/Zen*.app/*"
        ]
        init() {}
        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? enabled
            pathPatterns = try c.decodeIfPresent([String].self, forKey: .pathPatterns) ?? pathPatterns
        }
    }
    var desktop = Desktop()
    var cli = CLI()
    var browsers = Browsers()

    init() {}
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        desktop = try c.decodeIfPresent(Desktop.self, forKey: .desktop) ?? desktop
        cli = try c.decodeIfPresent(CLI.self, forKey: .cli) ?? cli
        browsers = try c.decodeIfPresent(Browsers.self, forKey: .browsers) ?? browsers
    }

    func validate() throws {
        // CLI matches receive signals, so a pattern must name a specific absolute
        // location: `*`, `/usr/*` or `~/*` could match unrelated programs.
        for pattern in cli.pathPatterns {
            try require(pattern.hasPrefix("/") || pattern.hasPrefix("~/"), "targets.cli.pathPatterns 必须是绝对路径或以 ~/ 开头：\(pattern)")
            try require(pattern.lowercased().contains("claude"), "targets.cli.pathPatterns 每一项都必须包含 claude，避免误伤其他程序：\(pattern)")
        }
        try require(cli.nodeScriptMarkers.allSatisfy { $0.lowercased().contains("claude") },
                    "targets.cli.nodeScriptMarkers 每一项都必须包含 claude")
        try require(!cli.enabled || !(cli.pathPatterns.isEmpty && cli.nodeScriptMarkers.isEmpty), "targets.cli 已启用，但没有任何匹配条件")
        try require(browsers.pathPatterns.allSatisfy { !$0.isEmpty }, "targets.browsers.pathPatterns 不能包含空字符串")
    }
}

struct LogSettings: Codable {
    var maxBytes = 5 * 1024 * 1024
    var keepFiles = 3
    init() {}
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        maxBytes = try c.decodeIfPresent(Int.self, forKey: .maxBytes) ?? maxBytes
        keepFiles = try c.decodeIfPresent(Int.self, forKey: .keepFiles) ?? keepFiles
    }
    func validate() throws {
        try require((65_536...104_857_600).contains(maxBytes), "log.maxBytes 必须在 65536–104857600 之间")
        try require((1...9).contains(keepFiles), "log.keepFiles 必须在 1–9 之间")
    }
}

struct Settings: Codable {
    var policy: Policy = .tun
    var socketPath = "auto"
    var protectedDomains = defaultProtectedDomains
    var connectivity = ConnectivitySettings()
    var pinnedProxy: PinnedProxy?
    var thresholds = Thresholds()
    var action = ActionSettings()
    var targets = TargetSettings()
    var log = LogSettings()

    init() {}
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        policy = try c.decodeIfPresent(Policy.self, forKey: .policy) ?? policy
        socketPath = try c.decodeIfPresent(String.self, forKey: .socketPath) ?? socketPath
        protectedDomains = try c.decodeIfPresent([String].self, forKey: .protectedDomains)?.map { $0.lowercased() } ?? protectedDomains
        connectivity = try c.decodeIfPresent(ConnectivitySettings.self, forKey: .connectivity) ?? connectivity
        pinnedProxy = try c.decodeIfPresent(PinnedProxy.self, forKey: .pinnedProxy)
        thresholds = try c.decodeIfPresent(Thresholds.self, forKey: .thresholds) ?? thresholds
        action = try c.decodeIfPresent(ActionSettings.self, forKey: .action) ?? action
        targets = try c.decodeIfPresent(TargetSettings.self, forKey: .targets) ?? targets
        log = try c.decodeIfPresent(LogSettings.self, forKey: .log) ?? log
    }

    func validate() throws {
        try require(socketPath == "auto" || socketPath.hasPrefix("/"), "socketPath 必须是 auto 或绝对路径")
        try require((1...64).contains(protectedDomains.count) && Set(protectedDomains).count == protectedDomains.count,
                    "protectedDomains 需要 1–64 个不重复的域名")
        for domain in protectedDomains {
            try require(domain.range(of: "^([a-z0-9]([a-z0-9-]*[a-z0-9])?\\.)+[a-z0-9-]{2,}$", options: .regularExpression) != nil,
                        "protectedDomains 中的域名无效：\(domain)")
        }
        try require(connectivity.isValid, "connectivity 设置无效")
        guard let pinnedProxy else { throw ConfigurationError("缺少有效的 pinnedProxy，无法核验专用入口和策略组") }
        try pinnedProxy.validate()
        try thresholds.validate()
        try action.validate()
        try targets.validate()
        try log.validate()
    }

    static func parse(_ data: Data) throws -> Settings {
        let settings: Settings
        do { settings = try JSONDecoder().decode(Settings.self, from: data) }
        catch let error as DecodingError { throw ConfigurationError("settings.json 解析失败：\(describe(error))") }
        try settings.validate()
        return settings
    }

    static func load(path: String) throws -> Settings {
        guard let data = FileManager.default.contents(atPath: path) else { throw ConfigurationError("无法读取 \(path)") }
        return try parse(data)
    }

    private static func describe(_ error: DecodingError) -> String {
        func place(_ context: DecodingError.Context) -> String {
            context.codingPath.map(\.stringValue).joined(separator: ".")
        }
        switch error {
        case .keyNotFound(let key, let context): return "缺少字段 \((context.codingPath + [key]).map(\.stringValue).joined(separator: "."))"
        case .typeMismatch(_, let context), .valueNotFound(_, let context): return "字段 \(place(context)) 的类型不正确"
        case .dataCorrupted(let context): return context.codingPath.isEmpty ? "不是有效的 JSON" : "字段 \(place(context)) 的值无效"
        @unknown default: return "格式错误"
        }
    }

    /// "auto" is resolved on each use, so a relocated controller socket is picked up.
    var resolvedSocketPath: String {
        guard socketPath == "auto" else { return socketPath }
        let temporary = NSTemporaryDirectory()
        let candidates = ["/var/run/clash-verge-service/users/\(getuid())/verge-mihomo.sock",
                          (temporary as NSString).appendingPathComponent("verge-mihomo.sock"),
                          "/tmp/verge/verge-mihomo.sock"]
        return candidates.first { FileManager.default.fileExists(atPath: $0) } ?? candidates[0]
    }
}
