import Foundation
import os

enum SubscriptionError: Error {
    case address, redirect, response, download, unchanged, latency, protocols, options, empty
}

struct SubscriptionUsage: Codable, Equatable, Sendable {
    let upload: Int64?
    let download: Int64?
    let total: Int64?
    let expires: Date?

    var used: Int64? {
        guard let upload, let download, upload <= Int64.max - download else { return nil }
        return upload + download
    }

    init?(_ header: String?) {
        guard let header, header.utf8.count <= 2048 else { return nil }
        var fields = [String: Int64]()
        var seen = Set<String>()
        for item in header.split(separator: ";") {
            let pair = item.split(separator: "=", maxSplits: 1)
            guard pair.count == 2 else { continue }
            let key = pair[0].trimmingCharacters(in: .whitespaces).lowercased()
            guard ["upload", "download", "total", "expire"].contains(key) else { continue }
            guard seen.insert(key).inserted else { return nil }
            let value = pair[1].trimmingCharacters(in: .whitespaces)
            if value.utf8.allSatisfy({ (48...57).contains($0) }), let number = Int64(value) {
                fields[key] = number
            }
        }
        upload = fields["upload"]
        download = fields["download"]
        total = fields["total"].flatMap { $0 > 0 ? $0 : nil }
        expires = fields["expire"].flatMap { (1...253402300799).contains($0) ? Date(timeIntervalSince1970: Double($0)) : nil }
        if upload == nil && download == nil && total == nil && expires == nil { return nil }
    }
}

struct SubscriptionDownload: Sendable {
    let data: Data
    var usage: SubscriptionUsage? = nil
}

enum RefreshInterval: Int, Codable, CaseIterable, Sendable {
    case off = 0, hourly = 1, six = 6, twelve = 12, daily = 24
}

enum RefreshOutcome: String, Codable, Sendable {
    case current, updated, review, failed
}

struct RefreshEvent: Codable, Equatable, Sendable {
    enum Origin: String, Codable, Sendable { case imported, manual, automatic, edited, restored }
    let date: Date
    let origin: Origin
    let outcome: RefreshOutcome
    let added: Int
    let removed: Int
}

struct RefreshState: Codable, Equatable, Sendable {
    var interval: RefreshInterval = .off
    var checked: Date?
    var attempt: Date?
    var outcome: RefreshOutcome?
    var usage: SubscriptionUsage?

    // Absent on pre-history sidecars.
    var history: [RefreshEvent]?

    func due(since updated: Date) -> Date? {
        guard interval != .off else { return nil }
        if outcome == .failed, let attempt { return attempt.addingTimeInterval(15 * 60) }
        return (attempt ?? checked ?? updated).addingTimeInterval(Double(interval.rawValue) * 3600)
    }

    mutating func record(_ outcome: RefreshOutcome, at time: Date, usage: SubscriptionUsage? = nil,
                         origin: RefreshEvent.Origin = .manual, added: Int = 0, removed: Int = 0) {
        let event = RefreshEvent(date: time, origin: origin, outcome: outcome, added: added, removed: removed)
        history = [event] + (history ?? []).prefix(11)
        attempt = time
        self.outcome = outcome
        if outcome != .failed {
            checked = time
            self.usage = usage
        }
    }
}

struct LatencySample: Codable, Equatable, Sendable {
    let milliseconds: Int
    let date: Date

    func valid(at now: Date) -> Bool {
        let age = now.timeIntervalSince(date)
        return age >= 0 && age < (milliseconds > 0 ? 900 : 120)
    }
}

struct NodeQuality: Sendable {
    static let limit = 6
    let samples: [LatencySample]

    init(_ history: [LatencySample], at now: Date) {
        samples = Array(history.lazy.filter { (0..<(7 * 86400)).contains(now.timeIntervalSince($0.date)) }
            .prefix(Self.limit))
    }

    // Newest first. Failed checks affect reliability and streaks, never latency.
    var score: Int? {
        guard samples.count >= 3 else { return nil }
        let values = samples.filter { $0.milliseconds > 0 }.map { Double($0.milliseconds) }
        guard values.count >= 2 else { return nil }
        let mean = values.reversed().dropFirst().reduce(values.last!) { 0.6 * $0 + 0.4 * $1 }
        let jitter = zip(values, values.dropFirst()).reduce(0.0) { $0 + abs($1.0 - $1.1) } / Double(values.count - 1)
        let reliability = Double(values.count) / Double(samples.count)
        let stability = Double(samples.prefix { $0.milliseconds > 0 }.count) / Double(samples.count)
        let points = 45 * reliability + 30 / (1 + mean / 200) + 15 / (1 + jitter / 60) + 10 * stability
        return Int(points.rounded())
    }

    var successes: Int { samples.filter { $0.milliseconds > 0 }.count }
    var median: Int? {
        let values = samples.map(\.milliseconds).filter { $0 > 0 }.sorted()
        guard !values.isEmpty else { return nil }
        let lower = values[(values.count - 1) / 2], upper = values[values.count / 2]
        return lower + (upper - lower) / 2
    }
}

struct SubscriptionPreview: Identifiable, Sendable {
    let id: UUID
    let names: [String]
    let protocols: [String]
    let skipped: Int
    let clash: Bool
    let singbox: Bool
    let options: Int
    let malformed: Int
    var other: Int { skipped - options - malformed }
    var needsConsent: Bool { skipped > 0 || clash || singbox }
    let selection: Int?
    let added: Int
    let removed: Int
    let updating: Bool
    let usage: SubscriptionUsage?
}

// The URL can contain a bearer token. Keep it out of summaries, redirect
// requests, credential/cookie storage, persistent caches and diagnostics.
struct SubscriptionSource: Codable, Equatable, Sendable {
    let address: String
    let updated: Date
    // Present only when the approved list differs from the downloaded body.
    var original: Data? = nil

    static func validatedURL(_ input: String) throws -> URL {
        let raw = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard raw.utf8.count <= 4096, !raw.contains("\\"),
              !raw.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) ||
                  CharacterSet.controlCharacters.contains($0) }),
              let parts = URLComponents(string: raw), parts.scheme?.lowercased() == "https",
              let host = parts.host, !host.isEmpty, parts.user == nil, parts.password == nil,
              parts.fragment == nil, (1...65535).contains(parts.port ?? 443),
              let url = parts.url, url.absoluteString.utf8.count <= 4096
        else { throw SubscriptionError.address }
        return url
    }
}

final class SubscriptionClient: NSObject, URLSessionTaskDelegate, Sendable {
    // A refused redirect may surface as a transport error instead of a 3xx.
    // Each download owns its delegate, including when requests overlap.
    private let refusedRedirect = OSAllocatedUnfairLock(initialState: false)

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        refusedRedirect.withLock { $0 = true }
        completionHandler(nil)
    }

    static func fetch(_ url: URL) async throws -> SubscriptionDownload {
        try await download(url, configuration: .ephemeral)
    }

    static func download(_ url: URL, configuration: URLSessionConfiguration, limit: Int = NodeCompilation.limit) async throws -> SubscriptionDownload {
        _ = try SubscriptionSource.validatedURL(url.absoluteString)
        configuration.httpShouldSetCookies = false
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.timeoutIntervalForRequest = 15
        configuration.timeoutIntervalForResource = 30
        let client = SubscriptionClient()
        let session = URLSession(configuration: configuration, delegate: client, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        do {
            var request = URLRequest(url: url)
            request.setValue("NodalRoute-iOS/1", forHTTPHeaderField: "User-Agent")
            let (bytes, response) = try await session.bytes(for: request)
            guard let http = response as? HTTPURLResponse, http.url == url else { throw SubscriptionError.response }
            if (300..<400).contains(http.statusCode) { throw SubscriptionError.redirect }
            guard http.statusCode == 200 else { throw SubscriptionError.response }
            guard http.expectedContentLength <= limit else { throw NodeError.limit }
            var data = Data()
            if http.expectedContentLength > 0 { data.reserveCapacity(Int(http.expectedContentLength)) }
            for try await byte in bytes {
                guard data.count < limit else { throw NodeError.limit }
                if data.count % 4096 == 0 { try Task.checkCancellation() }
                data.append(byte)
            }
            try Task.checkCancellation()
            guard !data.isEmpty else { throw SubscriptionError.response }
            return SubscriptionDownload(data: data, usage: SubscriptionUsage(http.value(forHTTPHeaderField: "Subscription-Userinfo")))
        } catch let error as SubscriptionError { throw error }
          catch let error as NodeError { throw error }
          catch {
            try Task.checkCancellation()
            if client.refusedRedirect.withLock({ $0 }) { throw SubscriptionError.redirect }
            throw SubscriptionError.download
        }
    }
}

extension NodeCompilation {
    static func measure(_ node: NodeCompilation) async throws -> Int {
        // A bounded, private channel runs on a worker. Its result never
        // becomes the active tunnel and never changes the chosen node.
        try Task.checkCancellation()
        let token = NRReserveLatency()
        guard token != 0 else { throw SubscriptionError.latency }
        defer { NRCancelLatency(token) }
        let worker = Task.detached(priority: .userInitiated) {
            try Task.checkCancellation()
            var buffer = Array(node.config.utf8)
            defer { buffer.resetBytes(in: buffer.indices) }
            let size = Int32(buffer.count)
            let ms = NRMeasureSelected(token, &buffer, size)
            guard ms > 0 else { throw SubscriptionError.latency }
            return Int(ms)
        }
        return try await withTaskCancellationHandler {
            try await worker.value
        } onCancel: {
            worker.cancel()
            NRCancelLatency(token)
        }
    }
}

// Row identity is always the original catalog index. A filtered or sorted
// position must never be sent to the compiler as a selection.
enum NodeOrder: String, CaseIterable {
    case original, name, latency
}

extension ProfileSummary {
    func matchingNodes(search: String, order: NodeOrder, results: [Int: Int], family: String? = nil) -> [Int] {
        let terms = search.split(whereSeparator: { $0.isWhitespace }).map(String.init)
        let rows = names.indices.filter { index in
            (family == nil || protocolFamily(index) == family) && terms.allSatisfy { names[index].localizedCaseInsensitiveContains($0) ||
                protocols[index].localizedCaseInsensitiveContains($0) }
        }
        switch order {
        case .original: return rows
        case .name:
            return rows.sorted { names[$0].localizedStandardCompare(names[$1]) == .orderedAscending }
        case .latency:
            func rank(_ index: Int) -> Int {
                guard let ms = results[index] else { return Int.max - 1 }
                return ms > 0 ? ms : Int.max
            }
            return rows.sorted { rank($0) < rank($1) }
        }
    }
}

// A name hint only. Never resolve the server or disclose it to a GeoIP service.
enum NodeRegion {
    private static let aliases = [
        ("HK", ["香港", "hong kong", "hongkong", "hkg"]), ("TW", ["台湾", "台灣", "台北", "taiwan", "taipei"]),
        ("SG", ["新加坡", "狮城", "singapore", "sin"]), ("JP", ["日本", "东京", "東京", "大阪", "japan", "tokyo", "osaka"]),
        ("US", ["美国", "美國", "洛杉矶", "西雅图", "usa", "united states", "los angeles", "seattle", "new york"]),
        ("GB", ["英国", "伦敦", "uk", "london"]), ("DE", ["德国", "法兰克福", "frankfurt", "germany"]),
        ("KR", ["韩国", "首尔", "korea", "seoul"]), ("CA", ["加拿大", "canada", "toronto"]),
        ("AU", ["澳大利亚", "悉尼", "sydney", "australia"]), ("FR", ["法国", "巴黎", "france", "paris"]),
        ("NL", ["荷兰", "amsterdam"]), ("CN", ["中国", "上海", "北京", "shanghai", "beijing"])
    ]
    private static let codes = Set(Locale.Region.isoRegions.map(\.identifier))

    static func code(_ name: String) -> String {
        let scalars = name.unicodeScalars
        var first: UInt32?
        for scalar in scalars {
            guard (0x1F1E6...0x1F1FF).contains(scalar.value) else { first = nil; continue }
            if let first {
                let code = String(UnicodeScalar(first - 0x1F1E6 + 65)!) +
                           String(UnicodeScalar(scalar.value - 0x1F1E6 + 65)!)
                return codes.contains(code) ? code : ""
            }
            first = scalar.value
        }
        let lower = name.lowercased()
        let words = Set(lower.split { !$0.isLetter }.map(String.init))
        let padded = " " + lower.split { !$0.isLetter }.joined(separator: " ") + " "
        let matches = aliases.filter { code, hints in
            words.contains(code.lowercased()) || hints.contains {
                $0.first?.isASCII == true ? padded.contains(" " + $0 + " ") : lower.contains($0)
            }
        }
        return matches.count == 1 ? matches[0].0 : ""
    }
}

extension ProfileSummary {
    func protocolFamily(_ index: Int) -> String {
        String(protocols[index].prefix { !$0.isWhitespace && $0 != "·" })
    }

    func regions(_ indices: [Int]) -> [(code: String, indices: [Int])] {
        let groups = Dictionary(grouping: indices) { NodeRegion.code(names[$0]) }
        return groups.keys.sorted { a, b in
            if a.isEmpty || b.isEmpty { return !a.isEmpty }
            return (Locale.current.localizedString(forRegionCode: a) ?? a)
                .localizedStandardCompare(Locale.current.localizedString(forRegionCode: b) ?? b) == .orderedAscending
        }.map { ($0, groups[$0] ?? []) }
    }
}
