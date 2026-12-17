import Foundation
@testable import GuardCore

let group = "CLAUDE_PROXY_OR_BLOCK"
let noProcesses = ClaudeProcessProfile(paths: [])
let allProcesses = ClaudeProcessProfile.make(targets: TargetSettings())

func fixture(_ name: String) throws -> [String: Any] {
    let url = Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Fixtures")!
    return try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
}

func rule(_ type: String, _ payload: String, _ proxy: String, disabled: Bool = false) -> [String: Any] {
    ["type": type, "payload": payload, "proxy": proxy, "extra": ["disabled": disabled]]
}

let domainRules = defaultProtectedDomains.map { rule("DomainSuffix", $0, group) }

func verdict(_ rules: [[String: Any]], processes: ClaudeProcessProfile = allProcesses) -> RuleVerdict {
    RuleMatcher(rules).verdict(domains: defaultProtectedDomains, group: group, processes: processes)
}

extension RuleVerdict {
    var isMisrouted: Bool { if case .misrouted = self { return true } else { return false } }
    var isUnverifiable: Bool { if case .unverifiable = self { return true } else { return false } }
}

func settings(_ json: String) throws -> Settings { try Settings.parse(Data(json.utf8)) }
