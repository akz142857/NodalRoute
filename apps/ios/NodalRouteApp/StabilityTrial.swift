#if DEBUG || NR_M3_CHECKS
import Foundation

// Explicitly enabled on one profile revision in a development build.
// The local scope and UTC day never enter the support file.
struct StabilityTrial: Codable, Equatable {
    private let scope: UUID
    private var day: Int?
    private var durations = [Int]()
    private var attempts = 0
    private var stopped = 0
    private var streak = 0
    private var longest = 0
    private var exits = 0
    private var dns = 0
    private var ipv6 = 0
    private var toCell = 0
    private var toWiFi = 0
    private var outages = 0
    private var peak: UInt64 = 0
    private var misses = 0

    struct Summary: Encodable {
        let attempts, verified, stopped: Int
        let p95MS: Int?
        let activeDays, longestSeconds: Int
        let exitChecks, withDNS, withIPv6: Int
        let wifiToCell, cellToWiFi, interruptions, sampleGaps: Int
        let peakMiB: Double
    }

    init(snapshot: UUID) { scope = snapshot }
    func matches(_ id: UUID) -> Bool { id == scope }
    var summary: Summary {
        let n = durations.count
        return Summary(attempts: attempts, verified: n, stopped: stopped,
                       p95MS: n == 0 ? nil : durations.sorted()[(95 * n - 1) / 100],
                       activeDays: streak, longestSeconds: longest, exitChecks: exits, withDNS: dns,
                       withIPv6: ipv6, wifiToCell: toCell, cellToWiFi: toWiFi, interruptions: outages,
                       sampleGaps: misses, peakMiB: (Double(peak) / 1048576 * 10).rounded() / 10)
    }

    // Commit attempts first. A crash or rejection cannot silently leave the denominator.
    mutating func begin() -> Bool {
        guard attempts < 30 else { return false }
        attempts += 1
        return true
    }

    mutating func verified(_ ms: Int) {
        guard durations.count < attempts, ms >= 0 else { return }
        durations.append(ms)
    }
    mutating func stop() { if stopped < durations.count { stopped += 1 } }
    mutating func interrupted() { outages += 1 }

    mutating func observe(_ value: VPNReport, previous: VPNReport?, now: Date = Date()) {
        guard value.snapshot == scope, (0...1e10).contains(value.elapsed) else { return }
        longest = max(longest, Int(value.elapsed))
        if let health = value.health {
            peak = max(peak, health.highWater)
        }
        guard let previous, previous.query.generation == value.query.generation,
              previous.query.owner == value.query.owner, previous.snapshot == scope else { return }
        if let h = value.health, let p = previous.health, h.follows(p) {
            toCell += h.wifiToCell - p.wifiToCell
            toWiFi += h.cellToWifi - p.cellToWifi
            misses += h.gaps - p.gaps
        }
        guard value.elapsed > previous.elapsed, value.elapsed - previous.elapsed <= 5,
              value.up > previous.up, value.down > previous.down else { return }
        let today = Int(floor(now.timeIntervalSince1970 / 86400))
        guard today > (day ?? Int.min) else { return }
        streak = day == today - 1 ? streak + 1 : 1
        day = today
    }

    mutating func record(_ result: ExitChallenge.Evidence) {
        exits += 1
        if result.dns { dns += 1 }
        if result.ipv6 { ipv6 += 1 }
    }
}

// A dedicated TLS service must only echo a fresh hostname label for traffic
// from an allowed egress. No subscription, node or tunnel identity is sent.
struct ExitChallenge {
    let nonce = UUID().uuidString.lowercased()
    let url: URL
    struct Evidence {
        let dns, ipv6: Bool
    }

    init(domain: String) throws {
        let labels = domain.split(separator: ".", omittingEmptySubsequences: false)
        guard domain.utf8.count <= 215, labels.count >= 2,
              labels.last?.contains(where: { $0.isLetter }) == true,
              labels.allSatisfy({ label in
                  (1...63).contains(label.count) && label.first != "-" && label.last != "-" &&
                  label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
              }), let target = URL(string: "https://\(nonce).\(domain)/.well-known/nodalroute") else {
            throw VPNFailure.configuration
        }
        url = target
    }

    func confirm(_ data: Data, before a: VPNReport, after b: VPNReport) throws -> Evidence {
        guard data == Data(nonce.utf8), a.query.generation == b.query.generation, a.query.owner == b.query.owner,
              a.query.nonce != b.query.nonce, a.snapshot == b.snapshot, a.policy == b.policy,
              a.choices == b.choices, b.elapsed > a.elapsed, b.up > a.up, b.down > a.down,
              let first = a.health, let last = b.health, last.follows(first),
              last.revision == first.revision, last.wakes == first.wakes, last.sleeps == first.sleeps else {
            throw VPNFailure.changed
        }
        let dns = (a.dnsPackets.flatMap { x in b.dnsPackets.map { $0.sent > x.sent && $0.received > x.received } }) ?? false
        return Evidence(dns: dns, ipv6: last.v6Sent > first.v6Sent && last.v6Received > first.v6Received)
    }
}
#endif
