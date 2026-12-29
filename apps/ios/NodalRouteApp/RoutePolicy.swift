import Foundation

struct MobileRule: Codable, Equatable, Identifiable, Sendable {
    enum Kind: String, CaseIterable, Codable, Sendable { case domain, suffix, cidr, port }
    enum Transport: String, CaseIterable, Codable, Sendable { case any, tcp, udp }
    enum Action: String, CaseIterable, Codable, Sendable { case proxy, block, direct }

    var id = UUID()
    var kind: Kind = .suffix
    var value = ""
    var port: UInt16 = 0
    var network: Transport = .any
    var action: Action = .block
    var group: UUID?
}

struct LabQuery: Encodable, Sendable {
    let target: String
    let port: UInt16
    let network: MobileRule.Transport
}

struct LabTrace: Decodable, Sendable {
    let action: String
    let index: Int?
    let literal: Bool
    let dnsGuard: Bool
    let needsIP: Bool
    let needsSniff: Bool
}

struct RouteGroup: Codable, Identifiable, Equatable, Sendable {
    enum Strategy: String, Codable, CaseIterable { case manual, fastest, fallback, quality }
    var id = UUID()
    var name = ""
    var strategy: Strategy = .fastest
    var members = [Int]()

    func resolve(_ samples: [Int: Int], incumbent: Int? = nil, scores: [Int: Int] = [:]) throws -> Int {
        let available = members.filter { strategy == .manual || (samples[$0] ?? 0) > 0 }
        guard let first = available.first else { throw VPNFailure.selection }
        if strategy == .quality, available.allSatisfy({ scores[$0] != nil }) {
            let best = available.reduce(first) { scores[$1]! > scores[$0]! ? $1 : $0 }
            if let incumbent, available.contains(incumbent), scores[best]! - scores[incumbent]! < 8 { return incumbent }
            return best
        }
        guard strategy == .fastest || strategy == .quality else { return first }
        let best = available.reduce(first) { samples[$1]! < samples[$0]! ? $1 : $0 }
        // Single-sample jitter must not trigger a switch away from a healthy node.
        if let incumbent, available.contains(incumbent), let old = samples[incumbent], let new = samples[best],
           old - new < max(30, (old - 1) / 5 + 1) { return incumbent }
        return best
    }
}

struct MobileRuleSet: Codable, Identifiable, Equatable, Sendable {
    static let byteLimit = 16 * 1024
    var id = UUID()
    var name = ""
    var enabled = true
    var address: String?
    var interval: RefreshInterval?
    var appendBlocks: Bool?
    var rules = [MobileRule]()

    func nextCheck(after result: RuleCheck?) -> Date? {
        guard enabled, address != nil, let interval, interval != .off else { return nil }
        guard let result else { return .distantPast }
        let delay = result.outcome == .failed ? 900 : interval.rawValue * 3600
        return result.checked.addingTimeInterval(Double(delay))
    }

    func updated(with data: Data) throws -> MobileRuleSet {
        guard let first = rules.first, let text = String(data: data, encoding: .utf8) else { throw NodeError.invalid }
        var candidate = self
        candidate.rules = try Self.parse(text, action: first.action, group: first.group)
        return candidate
    }

    // Imports contain matchers only. Neither the destination nor the action
    // may be supplied by a remote resource.
    static func parse(_ input: String, action: MobileRule.Action, group: UUID?) throws -> [MobileRule] {
        guard input.utf8.count <= byteLimit, action != .direct, group == nil || action == .proxy else { throw NodeError.invalid }
        var rows = [MobileRule]()
        for raw in input.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let pair = line.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            guard pair.count == 2, rows.count < RoutePolicy.limit else { throw NodeError.invalid }
            var rule = MobileRule(value: pair[1], action: action, group: group)
            switch pair[0].uppercased() {
            case "DOMAIN": rule.kind = .domain
            case "DOMAIN-SUFFIX": rule.kind = .suffix
            case "IP-CIDR", "IP-CIDR6": rule.kind = .cidr
            case "DST-PORT":
                guard let port = UInt16(pair[1]), port > 0 else { throw NodeError.invalid }
                rule.kind = .port
                rule.port = port
                rule.value = ""
            default: throw NodeError.invalid
            }
            rows.append(rule)
        }
        guard !rows.isEmpty else { throw NodeError.invalid }
        var validation = rows
        for i in validation.indices { validation[i].group = nil }
        _ = try RoutePolicy(mode: .rule, rules: validation).compile()
        return rows
    }

    var text: String {
        rules.map { rule in
            switch rule.kind {
            case .domain: "DOMAIN," + rule.value
            case .suffix: "DOMAIN-SUFFIX," + rule.value
            case .cidr: "IP-CIDR," + rule.value
            case .port: "DST-PORT," + String(rule.port)
            }
        }.joined(separator: "\n")
    }
}

struct RuleCheck: Codable, Equatable, Sendable {
    let checked: Date
    let outcome: RefreshOutcome
    var pending: String?
}

struct RuleDiff: Sendable {
    let added: [String]
    let removed: [String]
    let reordered: Bool
    let onlyAppended: Bool

    init(old: String, new: String) {
        let before = old.split(separator: "\n").map(String.init)
        let after = new.split(separator: "\n").map(String.init)
        var counts = Dictionary(grouping: before, by: { $0 }).mapValues(\.count)
        var insertions: [String] = [], kept: [String] = []
        for line in after {
            if counts[line, default: 0] > 0 {
                counts[line, default: 0] -= 1
                kept.append(line)
            } else { insertions.append(line) }
        }
        // Preserve the earliest occurrence on both sides. Removing the
        // leading copy can otherwise conceal a change in match precedence.
        var remaining = Dictionary(grouping: after, by: { $0 }).mapValues(\.count)
        var deletions: [String] = [], original: [String] = []
        for line in before {
            if remaining[line, default: 0] > 0 {
                remaining[line, default: 0] -= 1
                original.append(line)
            } else { deletions.append(line) }
        }
        added = insertions
        removed = deletions
        reordered = original != kept
        onlyAppended = after.count > before.count && after.starts(with: before)
    }
}

struct RuleIssue: Decodable, Identifiable, Sendable {
    let earlier: Int
    let later: Int
    let kind: String
    var id: Int { later }
}

struct RoutePolicy: Codable, Equatable, Sendable {
    static let limit = 64
    var mode: RoutingMode = .global
    var dns: TunnelDNS = .cloudflare
    var rules = [MobileRule]()

    var groups = [RouteGroup]()
    var defaultGroup: UUID?
    var sets = [MobileRuleSet]()
    var resolver: ResolverEndpoint?
    var monitor: Bool?

    var withoutAutomation: Self {
        var copy = self
        copy.monitor = nil
        for i in copy.sets.indices {
            copy.sets[i].interval = nil
            copy.sets[i].appendBlocks = nil
        }
        return copy
    }

    var effective: [MobileRule] { rules + sets.filter(\.enabled).flatMap(\.rules) }
    var primary: RouteGroup? { groups.first { $0.id == defaultGroup } }
    var extra: [RouteGroup] {
        guard mode == .rule else { return [] }
        let used = Set(effective.compactMap(\.group))
        return groups.filter { $0.id != defaultGroup && used.contains($0.id) }
    }
    var required: [RouteGroup] { (primary.map { [$0] } ?? []) + extra }

    func groupName(_ id: UUID?) -> String? {
        groups.first { $0.id == (id ?? defaultGroup) }?.name
    }

    func sourceName(at index: Int) -> String? {
        let active = effective
        guard active.indices.contains(index) else { return nil }
        let id = active[index].id
        return sets.first { set in set.rules.contains { $0.id == id } }?.name
    }

    mutating func remap(from before: [String], to after: [String]) throws {
        for i in groups.indices {
            groups[i].members = try groups[i].members.map { index in
                guard before.indices.contains(index) else { throw NodeError.invalid }
                let matches = after.indices.filter { after[$0] == before[index] }
                guard matches.count == 1 else { throw VPNFailure.selection }
                return matches[0]
            }
        }
    }

    func validate(_ node: NodeCompilation) throws {
        try dns.validate(resolver, direct: active.direct)
        let all = rules + sets.flatMap(\.rules)
        guard groups.count <= 4, sets.count <= 8, all.count <= Self.limit,
              Set(groups.map(\.id)).count == groups.count, Set(sets.map(\.id)).count == sets.count,
              Set(all.map(\.id)).count == all.count, defaultGroup == nil || primary != nil,
              Set(groups.map { $0.name.lowercased() }).count == groups.count,
              Set(sets.map { $0.name.lowercased() }).count == sets.count,
              (groups.map(\.name) + sets.map(\.name)).allSatisfy({ !$0.isEmpty && $0.utf8.count <= 64 }),
              Set(groups.flatMap(\.members)).count <= 8 else { throw NodeError.limit }
        for group in groups {
            guard !group.members.isEmpty, Set(group.members).count == group.members.count,
                  group.members.allSatisfy(node.names.indices.contains) else { throw NodeError.invalid }
        }
        for item in sets {
            if let address = item.address { _ = try SubscriptionSource.validatedURL(address) }
            guard let first = item.rules.first, item.rules.allSatisfy({
                $0.action == first.action && $0.group == first.group && $0.action != .direct
            }) else { throw NodeError.invalid }
        }
        for rule in all where rule.group != nil {
            guard rule.action == .proxy, groupName(rule.group) != nil else { throw NodeError.invalid }
        }
        var everything = self
        everything.mode = .rule
        everything.rules = all
        everything.sets = []
        _ = try everything.compile()
    }

    var active: ActivePolicy {
        ActivePolicy(mode: mode, dns: dns, count: mode == .global ? 0 : effective.count,
                     direct: mode == .rule && effective.contains { $0.action == .direct })
    }

    // Row IDs only belong in the app's encrypted snapshot, not in the ABI.
    private struct Rule: Encodable {
        let kind: MobileRule.Kind
        let value: String
        let port: UInt16
        let network: MobileRule.Transport
        let action: MobileRule.Action
        let group: Int?
    }
    private struct Input: Encodable {
        let mode: RoutingMode
        let dns: TunnelDNS
        let rules: [Rule]
    }
    private struct Request: Encodable { let policy: Input; let query: LabQuery?; let audit: Bool }
    private struct Response: Decodable { let trace: LabTrace }

    func compile(query: LabQuery? = nil, audit: Bool = false) throws -> Data {
        let rules = effective
        let tags = extra.map(\.id)
        guard rules.count <= Self.limit, Set(rules.map(\.id)).count == rules.count else { throw NodeError.limit }
        let input = Input(mode: mode, dns: dns, rules: rules.map {
            Rule(kind: $0.kind, value: $0.value, port: $0.port, network: $0.network, action: $0.action,
                 group: $0.group.flatMap { tags.firstIndex(of: $0) })
        })
        let source = try JSONEncoder().encode(Request(policy: input, query: query, audit: audit))
        let capacity = 32 * 1024
        var output = [UInt8](repeating: 0, count: capacity)
        let length = source.withUnsafeBytes { bytes in
            nr_ios_policy(bytes.bindMemory(to: UInt8.self).baseAddress, source.count, &output, capacity)
        }
        if length == -3 { throw NodeError.limit }
        guard length > 0, length <= capacity else { throw NodeError.invalid }
        return Data(output.prefix(Int(length)))
    }

    func predict(_ query: LabQuery) throws -> LabTrace {
        try JSONDecoder().decode(Response.self, from: compile(query: query)).trace
    }

    func conflicts() throws -> [RuleIssue] {
        try JSONDecoder().decode([RuleIssue].self, from: compile(audit: true))
    }

    func configuration(_ node: NodeCompilation, members: [NodeCompilation]) throws -> Data {
        guard members.count == extra.count else { throw NodeError.invalid }
        var result = Data(node.config.utf8)
        guard result.last == 125 else { throw NodeError.invalid }
        result.removeLast()
        result.append(Data(",\"nr_policy\":".utf8))
        result.append(try compile())
        if !members.isEmpty {
            result.append(Data(",\"nr_groups\":[".utf8))
            for (i, member) in members.enumerated() {
                if i > 0 { result.append(44) }
                result.append(Data(member.config.utf8))
            }
            result.append(93)
        }
        result.append(125)
        guard result.count <= 16384 else { throw NodeError.limit }
        return result
    }

    func check(_ node: NodeCompilation, source: Data) throws {
        try validate(node)
        let resolved = try required.map { try NodeCompilation.compile(source, selected: $0.members[0]) }
        let base = primary == nil ? node : resolved[0]
        var bytes = Array(try configuration(base, members: Array(resolved.suffix(extra.count))))
        defer { bytes.resetBytes(in: bytes.indices) }
        let size = Int32(bytes.count)
        guard NRCheckNode(&bytes, size) == 0 else { throw NodeError.kernel }
    }
}

extension RoutePolicy {
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mode = try c.decode(RoutingMode.self, forKey: .mode)
        dns = try c.decode(TunnelDNS.self, forKey: .dns)
        rules = try c.decode([MobileRule].self, forKey: .rules)
        groups = try c.decodeIfPresent([RouteGroup].self, forKey: .groups) ?? []
        defaultGroup = try c.decodeIfPresent(UUID.self, forKey: .defaultGroup)
        resolver = try c.decodeIfPresent(ResolverEndpoint.self, forKey: .resolver)
        monitor = try c.decodeIfPresent(Bool.self, forKey: .monitor)
        sets = try c.decodeIfPresent([MobileRuleSet].self, forKey: .sets) ?? []
    }
}
