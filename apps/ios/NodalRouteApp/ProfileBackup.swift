import Foundation
import CommonCrypto
import CryptoKit
import Security

struct ProfileBackup: Codable, Sendable {
    let source: Data
    let selected: Int
    let identities: [String]
    let policy: RoutePolicy
    let subscription: String?
    let favorites: Set<Int>
    let name: String

    // Format 1 fixes the cost, salt length and cipher. Only the current
    // verified node source is portable. No derived config or session state.
    static let limit = 512 * 1024
    private static let magic = Data("NRBACKUP1".utf8)
    private static let saltSize = 16
    private static func key(_ password: String, salt: Data, iterations: UInt32 = 600_000) throws -> SymmetricKey {
        guard password.count >= 12, password.utf8.count <= 256, !password.allSatisfy(\.isWhitespace),
              salt.count == saltSize else { throw NodeError.invalid }
        var output = [UInt8](repeating: 0, count: 32)
        defer { output.resetBytes(in: output.indices) }
        let result = password.withCString { utf8 in
            salt.withUnsafeBytes { raw in
                CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), utf8, password.utf8.count,
                                     raw.bindMemory(to: UInt8.self).baseAddress, raw.count,
                                     CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), iterations, &output, 32)
            }
        }
        guard result == kCCSuccess else { throw NodeError.invalid }
        return SymmetricKey(data: output)
    }

    func seal(password: String) throws -> Data {
        var salt = Data(count: Self.saltSize)
        guard salt.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!) }) == errSecSuccess
        else { throw NodeError.invalid }
        let header = Self.magic + salt
        let key = try Self.key(password, salt: salt)
        var plain = try JSONEncoder().encode(self)
        defer { plain.resetBytes(in: plain.indices) }
        let box = try AES.GCM.seal(plain, using: key, authenticating: header)
        guard let data = box.combined, data.count + header.count <= Self.limit else { throw NodeError.limit }
        return header + data
    }

    static func open(_ data: Data, password: String) throws -> Self {
        let size = magic.count + saltSize
        guard data.count <= limit, data.count > size + 28, data.starts(with: magic) else { throw NodeError.invalid }
        let header = data.prefix(size)
        let key = try key(password, salt: header.suffix(saltSize))
        let box = try AES.GCM.SealedBox(combined: data.dropFirst(size))
        var plain = try AES.GCM.open(box, using: key, authenticating: header)
        defer { plain.resetBytes(in: plain.indices) }
        return try JSONDecoder().decode(Self.self, from: plain)
    }
}

struct BackupPreview: Identifiable, Sendable {
    let id: UUID
    let nodes: Int
    let groups: Int
    let sets: Int
    let rules: Int
    let direct: Bool
    let subscription: Bool
    let mode: RoutingMode
    let dns: TunnelDNS
}

// The encrypted desktop envelope is shared. The inner v2 document is
// append-only so a client without this capability must reject it.
extension ProfileBackup {
    private struct Envelope: Codable {
        var format = "nodalroute-e2e-v1"
        var kdf = "pbkdf2-hmac-sha256"
        var iterations: UInt32 = 600_000
        let salt_b64: Data
        let nonce_b64: Data
        let ciphertext_b64: Data
    }

    struct DesktopItem: Codable, Sendable {
        let name: String
        let raw: String
    }

    private struct Import: Decodable {
        let version: Int
        let profiles: [DesktopItem]
    }

    private struct Export: Encodable {
        let version = 2
        let exported_at = Date().ISO8601Format()
        let settings = ["profiles_only": true]
        let overrides = [String]()
        let profiles: [DesktopItem]
    }

    static let desktopLimit = 4 * 1024 * 1024

    static func desktopItems(_ data: Data, password: String) throws -> [DesktopItem] {
        guard data.count <= desktopLimit else { throw NodeError.limit }
        let env = try JSONDecoder().decode(Envelope.self, from: data)
        guard env.format == "nodalroute-e2e-v1", env.kdf == "pbkdf2-hmac-sha256",
              [100_000, 600_000].contains(env.iterations), env.salt_b64.count == 16,
              env.nonce_b64.count == 12, env.ciphertext_b64.count > 16 else { throw NodeError.invalid }
        let derived = try key(password, salt: env.salt_b64, iterations: env.iterations)
        let box = try AES.GCM.SealedBox(combined: env.nonce_b64 + env.ciphertext_b64)
        var bytes = try AES.GCM.open(box, using: derived, authenticating: Data(env.format.utf8))
        defer { bytes.resetBytes(in: bytes.indices) }
        let archive = try JSONDecoder().decode(Import.self, from: bytes)
        guard [1, 2].contains(archive.version), (1...128).contains(archive.profiles.count) else { throw NodeError.invalid }
        return archive.profiles
    }

    func desktopData(password: String) throws -> Data {
        let nodes = try NodeCompilation.editableNodes(source)
        let clean = try JSONSerialization.data(withJSONObject: ["outbounds": nodes], options: [.sortedKeys])
        guard clean.count <= NodeCompilation.limit else { throw NodeError.limit }
        let item = DesktopItem(name: name, raw: String(decoding: clean, as: UTF8.self))
        var bytes = try JSONEncoder().encode(Export(profiles: [item]))
        defer { bytes.resetBytes(in: bytes.indices) }
        var salt = Data(count: Self.saltSize)
        guard salt.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!) }) == errSecSuccess
        else { throw NodeError.invalid }
        let box = try AES.GCM.seal(bytes, using: Self.key(password, salt: salt),
                                   authenticating: Data("nodalroute-e2e-v1".utf8))
        return try JSONEncoder().encode(Envelope(salt_b64: salt, nonce_b64: Data(box.nonce),
                                                  ciphertext_b64: box.ciphertext + box.tag))
    }
}

struct DesktopSelection: Sendable {
    let id: UUID
    let names: [String]
}
