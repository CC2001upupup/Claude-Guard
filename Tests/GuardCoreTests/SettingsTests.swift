import Foundation
import Testing
@testable import GuardCore

@Suite struct SettingsTests {
    static let v120 = """
    {"policy":"tun","socketPath":"/tmp/test.sock","connectivity":{"enabled":false},
     "pinnedProxy":{"port":17897,"group":"G","nodeType":"Vless","allowedNodes":["a"]}}
    """

    @Test func readsVersion120Files() throws {
        let value = try settings(Self.v120)
        #expect(value.pinnedProxy?.allowedNodeTypes == ["Vless"])
        #expect(value.pinnedProxy?.allowedGroupTypes == [.selector])
        #expect(value.action.mode == .enforce && value.action.countdownSeconds == 10)
        #expect(value.protectedDomains == defaultProtectedDomains)
        #expect(value.thresholds == Thresholds())
        let explicit = Self.v120.replacingOccurrences(of: "\"policy\":", with: "\"action\":{\"mode\":\"alert-only\"},\"policy\":")
        let updated = try Settings.parse(mergedSettings(Data(explicit.utf8)))
        #expect(updated.action.mode == .alertOnly, "An explicit choice is kept")
        #expect(updated.thresholds.listenerRecheckSeconds == 1)
    }

    @Test func readsNewOptions() throws {
        let value = try settings("""
        {"protectedDomains":["Claude.ai"],"action":{"mode":"alert-only","countdownSeconds":0},
         "targets":{"cli":{"enabled":false},"browsers":{"enabled":false}},"log":{"keepFiles":5},
         "pinnedProxy":{"port":1,"group":"G","allowedNodes":["a"],"allowedNodeTypes":["Trojan","Hysteria2"],
                        "allowedGroupTypes":["URLTest","Fallback"],"allowDialerProxy":true}}
        """)
        #expect(value.protectedDomains == ["claude.ai"])
        #expect(value.action.mode == .alertOnly && value.action.countdownSeconds == 0)
        #expect(value.targets.desktop.enabled && !value.targets.cli.enabled && !value.targets.browsers.enabled)
        #expect(value.pinnedProxy?.allowedGroupTypes == [.urlTest, .fallback] && value.log.keepFiles == 5)
    }

    @Test(arguments: [
        "{", "[]",
        "{\"policy\":\"none\"}",
        "{\"socketPath\":\"relative.sock\"}",
        "{\"protectedDomains\":[]}", "{\"protectedDomains\":[\"*.claude.ai\"]}", "{\"protectedDomains\":[\"ai\"]}",
        "{\"action\":{\"mode\":\"off\"}}", "{\"action\":{\"countdownSeconds\":600}}",
        "{\"thresholds\":{\"recheckPolls\":0}}", "{\"thresholds\":{\"listenerRecheckSeconds\":3600}}",
        "{\"log\":{\"maxBytes\":1}}",
        "{\"targets\":{\"cli\":{\"pathPatterns\":[\"*\"]}}}", "{\"targets\":{\"cli\":{\"pathPatterns\":[\"/usr/bin/*\"]}}}",
        "{\"targets\":{\"cli\":{\"nodeScriptMarkers\":[\".js\"]}}}",
        "{\"pinnedProxy\":{\"port\":17897,\"group\":\"DIRECT\",\"allowedNodes\":[\"a\"]}}",
        "{\"pinnedProxy\":{\"port\":17897,\"group\":\"G\",\"allowedNodes\":[\"DIRECT\"]}}",
        "{\"pinnedProxy\":{\"port\":17897,\"group\":\"G\",\"allowedNodes\":[\"a\"],\"allowedNodeTypes\":[\"Direct\"]}}",
        "{\"pinnedProxy\":{\"port\":17897,\"group\":\"G\",\"allowedNodes\":[\"a\"],\"allowedGroupTypes\":[\"LoadBalance\"]}}",
        "{\"pinnedProxy\":{\"port\":0,\"group\":\"G\",\"allowedNodes\":[\"a\"]}}"
    ])
    func rejectsInvalidFiles(json: String) {
        var invalid = json
        if var object = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any],
           object["pinnedProxy"] == nil {
            object["pinnedProxy"] = ["port": 17897, "group": "G", "allowedNodes": ["a"]]
            invalid = String(decoding: try! JSONSerialization.data(withJSONObject: object), as: UTF8.self)
        }
        #expect(throws: ConfigurationError.self) { try settings(invalid) }
    }

    @Test(arguments: ["{}", #"{"pinnedProxy":null}"#, #"{"pinnedProxi":{"port":17897,"group":"G","allowedNodes":["a"]}}"#])
    func requiresPin(json: String) {
        #expect(throws: ConfigurationError.self) { try settings(json) }
    }

    @Test func mergeKeepsExistingValuesAndAddsDefaults() throws {
        let merged = try mergedSettings(Data(Self.v120.utf8))
        let object = try #require(try JSONSerialization.jsonObject(with: merged) as? [String: Any])
        #expect(object["socketPath"] as? String == "/tmp/test.sock")
        #expect((object["connectivity"] as? [String: Any])?["enabled"] as? Bool == false)
        #expect((object["action"] as? [String: Any])?["mode"] as? String == "enforce")
        let pin = try #require(object["pinnedProxy"] as? [String: Any])
        #expect(pin["nodeType"] as? String == "Vless" && pin["allowedNodeTypes"] == nil)
        #expect(object["protectedDomains"] == nil, "Built-in lists must stay upgradable")
        #expect(try mergedSettings(merged) == merged)
        _ = try Settings.parse(merged)
    }

    @Test func exampleIsValidOncePlaceholdersAreFilled() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        #expect(try Settings.load(path: root.appendingPathComponent("settings.example.json").path).action.mode == .enforce)
        let version = try String(contentsOf: root.appendingPathComponent("VERSION"), encoding: .utf8)
        #expect(version.trimmingCharacters(in: .whitespacesAndNewlines) == "Claude-Guard \(guardVersion)")
    }

    @Test func protectedHosts() {
        #expect(isProtectedHost("API.Claudemcpclient.com.", domains: defaultProtectedDomains))
        #expect(!isProtectedHost("notclaude.ai", domains: defaultProtectedDomains))
        for host in ["claude.app", "www.claude.dev", "clau.de"] {
            #expect(isProtectedHost(host, domains: defaultProtectedDomains))
        }
    }
}
