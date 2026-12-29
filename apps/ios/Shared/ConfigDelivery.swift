import CryptoKit
import Darwin
import Foundation
import Security

protocol DeliveryKeys: Sendable {
    func issue(_ key: Data, for id: UUID) throws
    func consume(_ id: UUID) throws -> Data
    func revoke(_ id: UUID)
}

// Only a short-lived, single-use key is shared. A new request invalidates
// any abandoned request. Neither executable stores the wire message on disk.
struct SharedDeliveryKeys: DeliveryKeys {
    static let shared = SharedDeliveryKeys()
    private func query(_ id: UUID? = nil) throws -> [String: Any] {
        #if NR_STORE
        let suffix = "com.claycosmos.nodalroute.ios.store.delivery"
        #else
        let suffix = "com.claycosmos.nodalroute.ios.delivery"
        #endif
        guard let group = Bundle.main.object(forInfoDictionaryKey: "NRDeliveryGroup") as? String,
              group.hasSuffix(suffix), !group.contains("$")
        else { throw DeliveryError.unavailable }
        var result: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccessGroup as String: group,
            kSecAttrService as String: "com.claycosmos.nodalroute.ios.delivery.v1",
            kSecAttrSynchronizable as String: false
        ]
        if let id { result[kSecAttrAccount as String] = id.uuidString }
        return result
    }

    func issue(_ key: Data, for id: UUID) throws {
        let status = SecItemDelete(try query() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw DeliveryError.unavailable }
        var fields = try query(id)
        fields[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        fields[kSecValueData as String] = key
        guard SecItemAdd(fields as CFDictionary, nil) == errSecSuccess else { throw DeliveryError.unavailable }
    }

    func consume(_ id: UUID) throws -> Data {
        let item = try query(id)
        var request = item
        request[kSecReturnData as String] = true
        var value: CFTypeRef?
        // Two competing readers cannot both delete the same unique account.
        guard SecItemCopyMatching(request as CFDictionary, &value) == errSecSuccess,
              let key = value as? Data, key.count == 32,
              SecItemDelete(item as CFDictionary) == errSecSuccess else { throw DeliveryError.unavailable }
        return key
    }

    func isAbsent(_ id: UUID) throws -> Bool {
        switch SecItemCopyMatching(try query(id) as CFDictionary, nil) {
        case errSecItemNotFound: return true
        case errSecSuccess: return false
        default: throw DeliveryError.unavailable
        }
    }

    func revoke(_ id: UUID) {
        if let item = try? query(id) { SecItemDelete(item as CFDictionary) }
    }
}

enum DeliveryError: Error { case unavailable, invalid, rejected }

// A control-plane probe only. It cannot authorize delivery or replace
// the signed receipt. No Keychain or engine access on either side.
struct DeliveryHello: Sendable {
    private let nonce = withUnsafeBytes(of: UUID().uuid) { Data($0) }
    var request: Data { Data("NRH1".utf8) + nonce }

    static func reply(to message: Data) -> Data? {
        guard message.count == 20, message.starts(with: "NRH1".utf8) else { return nil }
        return Data("NRA1".utf8) + message.suffix(16)
    }

    func accepts(_ reply: Data) -> Bool { reply == Data("NRA1".utf8) + nonce }
}

enum ConfigDelivery {
    enum Purpose: String, Codable { case validate, probe, selected, vpn }
    struct Payload: Codable, Sendable {
        let profile: UUID
        let snapshot: UUID
        let revision: UInt64
        let config: Data
        let ticket: Data?
        var generation: UUID? = nil
        var choices: [Int]? = nil
        var resolver: ResolverEndpoint? = nil
    }

    private struct Message: Codable {
        let id: UUID
        let sealed: Data
    }

    private struct Contents: Codable {
        let expires: Date
        let payload: Payload
    }

    struct Pending: Sendable {
        let id: UUID
        let wire: Data
        fileprivate let receiptKey: SymmetricKey

        func accepts(_ reply: Data) -> Bool {
            HMAC<SHA256>.isValidAuthenticationCode(reply, authenticating: wire, using: receiptKey)
        }
    }

    private static func derive(_ secret: SymmetricKey, _ role: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: secret, info: Data("NodalRoute.delivery.v1/\(role)".utf8),
                               outputByteCount: 32)
    }

    private static func context(_ owner: UUID, _ id: UUID, _ purpose: Purpose) -> Data {
        Data("NodalRoute.delivery.v1/\(purpose.rawValue)/\(owner)/\(id)".utf8)
    }

    static func prepare(_ payload: Payload, owner: UUID, purpose: Purpose,
                        keys: any DeliveryKeys = SharedDeliveryKeys.shared, now: Date = Date()) throws -> Pending {
        guard (1...16384).contains(payload.config.count), payload.revision > 0,
              (purpose == .probe) == (payload.ticket != nil),
              (purpose == .selected || purpose == .vpn) == (payload.generation != nil) else { throw DeliveryError.invalid }
        let id = UUID()
        let key = SymmetricKey(size: .bits256)
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        let data = try encoder.encode(Contents(expires: now.addingTimeInterval(30), payload: payload))
        let box = try AES.GCM.seal(data, using: derive(key, "payload"), authenticating: context(owner, id, purpose))
        guard let sealed = box.combined else { throw DeliveryError.invalid }
        let wire = try encoder.encode(Message(id: id, sealed: sealed))
        guard wire.count <= 20480 else { throw DeliveryError.invalid }
        try keys.issue(key.withUnsafeBytes { Data($0) }, for: id)
        return Pending(id: id, wire: wire, receiptKey: derive(key, "receipt"))
    }

    private static func open(_ wire: Data, owner: UUID, purpose: Purpose,
                             keys: any DeliveryKeys, now: Date) throws -> (Payload, SymmetricKey) {
        guard (1...20480).contains(wire.count) else { throw DeliveryError.invalid }
        let decoder = PropertyListDecoder()
        let message = try decoder.decode(Message.self, from: wire)
        let key = SymmetricKey(data: try keys.consume(message.id))
        let bytes = try AES.GCM.open(AES.GCM.SealedBox(combined: message.sealed), using: derive(key, "payload"),
                                     authenticating: context(owner, message.id, purpose))
        let contents = try decoder.decode(Contents.self, from: bytes)
        let payload = contents.payload
        guard contents.expires > now, contents.expires.timeIntervalSince(now) <= 30,
              (1...16384).contains(payload.config.count), payload.revision > 0,
              (purpose == .probe) == (payload.ticket != nil),
              (purpose == .selected || purpose == .vpn) == (payload.generation != nil)
        else { throw DeliveryError.invalid }
        return (payload, derive(key, "receipt"))
    }

    static func validate(_ wire: Data, owner: UUID, keys: any DeliveryKeys = SharedDeliveryKeys.shared,
                         now: Date = Date()) throws -> Data {
        let (payload, key) = try open(wire, owner: owner, purpose: .validate, keys: keys, now: now)
        var bytes = Array(payload.config)
        defer { bytes.resetBytes(in: bytes.indices) }
        guard NRCheckNode(&bytes, Int32(payload.config.count)) == 0 else { throw DeliveryError.rejected }
        return Data(HMAC<SHA256>.authenticationCode(for: wire, using: key))
    }

    static func vpn(_ wire: Data, owner: UUID, generation: UUID,
                    keys: any DeliveryKeys = SharedDeliveryKeys.shared) throws -> Payload {
        let (payload, _) = try open(wire, owner: owner, purpose: .vpn, keys: keys, now: Date())
        guard payload.generation == generation else { throw DeliveryError.invalid }
        return payload
    }

    static func selected(_ wire: Data, owner: UUID, generation: UUID,
                         keys: any DeliveryKeys = SharedDeliveryKeys.shared) throws -> Data {
        let (payload, _) = try open(wire, owner: owner, purpose: .selected, keys: keys, now: Date())
        guard payload.generation == generation else { throw DeliveryError.invalid }
        return payload.config
    }

    static func probe(_ wire: Data, owner: UUID, generation: UUID,
                      keys: any DeliveryKeys = SharedDeliveryKeys.shared) throws -> (ProbeTicket, Data) {
        let (payload, _) = try open(wire, owner: owner, purpose: .probe, keys: keys, now: Date())
        guard payload.snapshot == generation, payload.profile == owner, let ticket = payload.ticket else {
            throw DeliveryError.invalid
        }
        return (try ProbeTicket(ticket), payload.config)
    }
}

// Requests are scoped to one extension run. No node credentials, addresses,
// subscription names or payload bytes are included in live reports.
struct VPNQuery: Codable, Equatable, Sendable {
    let owner: UUID
    let generation: UUID
    let nonce: UUID
}

enum RoutingMode: String, Codable, CaseIterable, Sendable { case global, rule }

// Kept inside encrypted snapshots and delivery. Live reports carry only the mode.
struct ResolverEndpoint: Codable, Equatable, Sendable {
    var addresses = ""
    var endpoint = ""

    var servers: [String] {
        addresses.split(separator: ",", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
    }

    static func hostname(_ name: String) -> Bool {
        let labels = name.split(separator: ".", omittingEmptySubsequences: false)
        return name.utf8.count <= 253 && labels.count >= 2 && labels.last?.contains(where: \.isLetter) == true &&
            labels.allSatisfy { part in
                (1...63).contains(part.utf8.count) && part.first != "-" && part.last != "-" &&
                    part.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
            }
    }

    func valid(for mode: TunnelDNS) -> Bool {
        guard addresses.utf8.count <= 128, !addresses.utf8.contains(0), (1...2).contains(servers.count),
              Set(servers).count == servers.count, servers.allSatisfy({ ip in
                  var v4 = in_addr(), v6 = in6_addr()
                  if inet_pton(AF_INET, ip, &v4) == 1 {
                      let first = UInt32(bigEndian: v4.s_addr) >> 24
                      return first != 0 && first != 127 && first < 224
                  }
                  guard inet_pton(AF_INET6, ip, &v6) == 1 else { return false }
                  return withUnsafeBytes(of: v6) { bytes in
                      bytes[0] != 255 && bytes.prefix(12).contains(where: { $0 != 0 }) &&
                          !(bytes.prefix(10).allSatisfy { $0 == 0 } && bytes[10] == 255 && bytes[11] == 255)
                  }
              }) else { return false }
        switch mode {
        case .custom: return endpoint.isEmpty
        case .dot: return Self.hostname(endpoint)
        case .doh:
            guard endpoint.utf8.count <= 512, let url = URLComponents(string: endpoint),
                  let host = url.host, Self.hostname(host), url.scheme == "https", url.port == nil,
                  url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
                  endpoint == "https://" + host + url.path, url.path.hasPrefix("/"),
                  !url.path.hasPrefix("//"), url.path.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "-._~/".contains($0)) })
            else { return false }
            return true
        default: return false
        }
    }
}

enum TunnelDNS: String, Codable, CaseIterable, Sendable {
    case cloudflare, quad9, google, custom, doh, dot
    var configured: Bool { self == .custom || self == .dot || self == .doh }
    func validate(_ resolver: ResolverEndpoint?, direct: Bool) throws {
        guard configured ? resolver?.valid(for: self) == true : resolver == nil,
              !(direct && (self == .doh || self == .dot)) else { throw DeliveryError.invalid }
    }
    var name: String {
        switch self {
        case .cloudflare: "Cloudflare"
        case .quad9: "Quad9"
        case .google: "Google"
        case .custom: "DNS (IP)"
        case .doh: "DNS over HTTPS"
        case .dot: "DNS over TLS"
        }
    }
    var servers: [String] {
        switch self {
        case .cloudflare: ["1.1.1.1", "1.0.0.1"]
        case .quad9: ["9.9.9.9", "149.112.112.112"]
        case .google: ["8.8.8.8", "8.8.4.4"]
        case .custom, .doh, .dot: []
        }
    }
}

// A policy summary deliberately contains no match values or node identifiers.
struct ActivePolicy: Codable, Sendable, Equatable {
    let mode: RoutingMode
    let dns: TunnelDNS
    let count: Int
    let direct: Bool
}

struct DNSPackets: Codable, Equatable, Sendable {
    let sent: UInt64
    let received: UInt64
}

struct VPNReport: Codable, Sendable {
    let query: VPNQuery
    let snapshot: UUID
    let elapsed: TimeInterval
    let up: UInt64
    let down: UInt64
    var policy: ActivePolicy? = nil
    var choices: [Int]? = nil
    var dnsPackets: DNSPackets? = nil
    var memory: MemorySample? = nil
    var health: TunnelHealth? = nil
    var hits: [UInt64]? = nil
}
