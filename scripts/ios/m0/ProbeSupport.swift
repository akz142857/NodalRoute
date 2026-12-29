import Foundation

struct ProbeTicket: Sendable {
    static let local = "192.0.2.1"
    static let destination = "192.0.2.42"
    static let local6 = "2001:db8::1"
    static let destination6 = "2001:db8::42"
    static let domain = "m0b.test"
    static let port: UInt16 = 41001
    let data: Data
    let server: String
    enum Scenario: UInt8, Sendable { case smoke, recovery, protocols, handoff }
    let scenario: Scenario

    init(_ data: Data) throws {
        let bytes = Array(data)
        guard (30...31).contains(bytes.count), let mode = Scenario(rawValue: bytes.count == 30 ? 0 : bytes[30]) else { throw ProbeError.invalidFrame }
        let now = UInt64(Date().timeIntervalSince1970)
        let expiry = bytes[22..<30].reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        guard expiry > now, expiry <= now + 610, bytes[4] >= 4,
              bytes[0] == 10 || (bytes[0] == 172 && (16...31).contains(bytes[1])) ||
              (bytes[0] == 192 && bytes[1] == 168)
        else { throw ProbeError.invalidFrame }
        self.data = data
        scenario = mode
        server = bytes.prefix(4).map(String.init).joined(separator: ".")
    }
}

// The configuration owner survives restarts. Each start has a separate
// generation. Only a matching reply can advance the running test.
struct PumpReport: Codable, Sendable {
    let generation: UUID
    let process: Int32
    let counts: [Int]

    func valid(for expected: UUID) -> Bool {
        generation == expected && process > 1 && counts.count == 2 && counts.allSatisfy { $0 > 0 }
    }
}

struct ProbeProfile: Equatable, Sendable {
    let owner: String
    let provider: String
    let name: String
    let server: String
    let automatic: Bool
    let fullTunnel: Bool

    static func expected(_ id: String, provider: String) -> Self {
        Self(owner: id, provider: provider, name: "NodalRoute M0-B", server: "NodalRoute M0-B",
             automatic: false, fullTunnel: false)
    }
}

// Do not equate a path update, or a mixed path, with a successful reconnect.
struct Handoff: Sendable {
    enum Link: Sendable { case wifi, cellular, unknown }
    private(set) var link = Link.unknown
    private(set) var revision = 0
    private(set) var changed = ContinuousClock.now

    mutating func observe(online: Bool, wifi: Bool, cellular: Bool) {
        let next: Link = !online || wifi == cellular ? .unknown : (wifi ? .wifi : .cellular)
        guard next != link else { return }
        link = next
        revision += 1
        changed = .now
    }

    func stable(_ type: Link, after previous: Int, at now: ContinuousClock.Instant = .now) -> Bool {
        link == type && revision > previous && now - changed >= .seconds(1)
    }
}

// DNS wire challenge. The test server returns exactly one uncompressed,
// zero-TTL answer. Match the entire message, including ID and random name.
struct DNSProbe: Sendable {
    let query: Data
    let expected: Data
    init(ipv6: Bool) {
        let uuid = UUID()
        let label = uuid.uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let id = [uuid.uuid.0, uuid.uuid.1]
        var name = Data([32])
        name.append(contentsOf: label.utf8)
        for part in ProbeTicket.domain.split(separator: ".") {
            name.append(UInt8(part.utf8.count))
            name.append(contentsOf: part.utf8)
        }
        name.append(0)
        let item = name + Data([0, ipv6 ? 28 : 1, 0, 1])
        query = Data(id + [1,0, 0,1, 0,0, 0,0, 0,0]) + item
        let answer = ipv6 ? Data([32,1,13,184,0,1,0,0,0,0,0,0,0,0,0,66]) : Data([203,0,113,42])
        var response = Data(id + [0x85,0, 0,1, 0,1, 0,0, 0,0])
        response.append(item)
        response.append(item)
        response.append(contentsOf: [0,0,0,0,0,UInt8(answer.count)])
        response.append(answer)
        expected = response
    }
}
