import Foundation

enum NodeError: Error {
    case invalid, unsupported, limit, kernel, file
}

struct NodeCompilation: Decodable, Sendable {
    let names: [String]
    let identities: [String]
    let protocols: [String]
    let method: String
    let config: String
    let protocolName: String

    private enum CodingKeys: String, CodingKey {
        case names, identities, protocols, method, config
        case protocolName = "protocol_name"
    }

    var protocolLabel: String {
        switch protocolName {
        case "shadowsocks": "SS · " + method
        case "trojan": "Trojan · " + method
        case "hysteria2": "Hysteria2 · " + method
        case "vmess": "VMess · " + method
        default: protocolName.uppercased() + " · " + method
        }
    }

    static let limit = 256 * 1024

    struct Extraction: Decodable {
        let source: String
        let skipped: Int
        let clash: Bool
        let singbox: Bool
        let options: Int
        let malformed: Int
    }

    static func extract(_ input: Data) throws -> Extraction {
        let data = try translate(input, selected: nil)
        guard let value = try? JSONDecoder().decode(Extraction.self, from: data),
              !value.source.isEmpty, value.source.utf8.count <= limit,
              (0...128).contains(value.skipped), (0...value.skipped).contains(value.options),
              (0...(value.skipped - value.options)).contains(value.malformed),
              value.skipped > 0 || value.clash || value.singbox
        else { throw NodeError.invalid }
        return value
    }

    private static func translate(_ source: Data, selected: Int?) throws -> Data {
        guard source.count <= limit else { throw NodeError.limit }
        guard !source.isEmpty, (selected ?? 0) >= 0 else { throw NodeError.invalid }
        // Extracted YAML/links cross the ABI as a JSON string with escaping.
        let capacity = selected == nil ? 2 * limit + 1024 : 96 * 1024
        var output = [UInt8](repeating: 0, count: capacity)
        defer { output.resetBytes(in: output.indices) }
        let count = source.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self).baseAddress
            if let selected { return nr_ios_compile(bytes, source.count, selected, &output, capacity) }
            return nr_ios_extract(bytes, source.count, &output, capacity)
        }
        switch count {
        case -2: throw NodeError.unsupported
        case -3: throw NodeError.limit
        case -5: throw SubscriptionError.protocols
        case -6: throw SubscriptionError.options
        case -7: throw SubscriptionError.empty
        case 1...Int32(capacity): break
        default: throw NodeError.invalid
        }
        return Data(output.prefix(Int(count)))
    }

    // Only the profile actor may use these dictionaries. They include credentials.
    static func editableNodes(_ source: Data) throws -> [[String: Any]] {
        guard !source.isEmpty, source.count <= limit else { throw NodeError.limit }
        var bytes = [UInt8](repeating: 0, count: limit)
        defer { bytes.resetBytes(in: bytes.indices) }
        let n = source.withUnsafeBytes { raw in
            nr_ios_catalog(raw.bindMemory(to: UInt8.self).baseAddress, source.count, &bytes, limit)
        }
        guard n > 0, n <= limit else { throw n == -3 ? NodeError.limit : NodeError.invalid }
        var data = Data(bytes.prefix(Int(n)))
        defer { data.resetBytes(in: data.indices) }
        guard let list = try JSONSerialization.jsonObject(with: data) as? [[String: Any]], !list.isEmpty
        else { throw NodeError.invalid }
        return list
    }

    func changes(from previous: NodeCompilation?, selected: Int) -> (selection: Int?, added: Int, removed: Int) {
        guard let previous else { return (0, names.count, 0) }
        let matches = identities.indices.filter { identities[$0] == previous.identities[selected] }
        var remaining = previous.identities
        var added = 0
        for identity in identities {
            if let i = remaining.firstIndex(of: identity) { remaining.remove(at: i) }
            else { added += 1 }
        }
        return (matches.count == 1 ? matches.first : nil, added, remaining.count)
    }

    static func compile(_ source: Data, selected: Int = 0) throws -> Self {
        let data = try translate(source, selected: selected)
        guard let node = try? JSONDecoder().decode(Self.self, from: data),
              node.names.count == node.protocols.count, node.names.count == node.identities.count, node.names.indices.contains(selected), node.config.utf8.count <= 16384
        else { throw NodeError.invalid }
        return node
    }

    func load() throws {
        var bytes = Array(config.utf8)
        defer { bytes.resetBytes(in: bytes.indices) }
        let size = Int32(bytes.count)
        guard NRCheckNode(&bytes, size) == 0 else { throw NodeError.kernel }
    }

    // The signed app's temporary test profile has no dependency on the
    // imported list. It uses the same compiler, pinned to the ticket.
    static func probe(_ ticket: ProbeTicket) throws -> Data {
        let bytes = Array(ticket.data.prefix(22))
        let port = Int(bytes[4]) * 256 + Int(bytes[5])
        let key = Data(bytes[6..<22]).base64EncodedString()
        let user = Data("2022-blake3-aes-128-gcm:\(key)".utf8).base64EncodedString()
        let node = try compile(Data("ss://\(user)@\(ticket.server):\(port)#Test".utf8))
        return Data(node.config.utf8)
    }
}

enum NodeSource: Sendable {
    case text(Data)
    case file(URL)

    func read(limit: Int = NodeCompilation.limit) throws -> Data {
        switch self {
        case .text(let data): return data
        case .file(let url):
            let access = url.startAccessingSecurityScopedResource()
            defer { if access { url.stopAccessingSecurityScopedResource() } }
            guard url.isFileURL,
                  (try? url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true,
                  let handle = try? FileHandle(forReadingFrom: url)
            else { throw NodeError.file }
            defer { try? handle.close() }
            var data = Data()
            do {
                while let part = try handle.read(upToCount: limit + 1 - data.count),
                      !part.isEmpty {
                    data.append(part)
                    if data.count > limit { throw NodeError.limit }
                }
            } catch let problem as NodeError { throw problem }
            catch { throw NodeError.file }
            return data
        }
    }
}

// A form projection, never a persisted schema. Existing credentials stay in
// ProfileStore. Reusing one for a different endpoint requires explicit re-entry.
struct ManualNode: Equatable, Sendable {
    enum Kind: String, CaseIterable, Sendable { case shadowsocks, trojan, vless, vmess, hysteria2 }
    enum Transport: Sendable { case tcp, websocket, reality }
    static let methods = ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
                          "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"]
    static let fingerprints = ["chrome", "firefox", "safari", "ios", "edge"]
    var kind = Kind.shadowsocks
    var name = ""
    var host = ""
    var port = "443"
    var secret = ""
    var method = methods[0]
    var transport = Transport.tcp
    var sni = ""
    var path = ""
    var wsHost = ""
    var vision = false
    var publicKey = ""
    var shortID = ""
    var fingerprint = fingerprints[0]

    init() {}

    init(redacting entry: [String: Any]) throws {
        guard let type = entry["type"] as? String, let kind = Kind(rawValue: type),
              let name = entry["tag"] as? String, let address = entry["server"] as? String,
              let number = entry["server_port"] as? Int else { throw NodeError.invalid }
        self.kind = kind
        self.name = name
        host = address
        port = String(number)
        method = entry["method"] as? String ?? Self.methods[0]
        let tls = entry["tls"] as? [String: Any]
        sni = tls?["server_name"] as? String ?? ""
        vision = entry["flow"] as? String == "xtls-rprx-vision"
        if let ws = entry["transport"] as? [String: Any] {
            transport = .websocket
            path = ws["path"] as? String ?? ""
            wsHost = (ws["headers"] as? [String: String])?["Host"] ?? ""
        } else if let reality = tls?["reality"] as? [String: Any] {
            transport = .reality
            publicKey = reality["public_key"] as? String ?? ""
            shortID = reality["short_id"] as? String ?? ""
            fingerprint = (tls?["utls"] as? [String: Any])?["fingerprint"] as? String ?? ""
        }
    }

    func canKeepCredential(from original: Self) -> Bool {
        var value = self
        value.name = original.name
        value.secret = ""
        return value == original
    }

    func outbound(original: [String: Any]? = nil) throws -> [String: Any] {
        let label = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let server = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !label.isEmpty, !server.isEmpty, let number = UInt16(port), number > 0,
              port.utf8.allSatisfy({ (48...57).contains($0) }) else { throw NodeError.invalid }
        if secret.isEmpty {
            guard var original, canKeepCredential(from: try Self(redacting: original)) else { throw NodeError.invalid }
            original["tag"] = label
            return original
        }
        var value: [String: Any] = ["tag": label, "type": kind.rawValue, "server": server, "server_port": number]
        value[kind == .vless || kind == .vmess ? "uuid" : "password"] = secret
        if kind == .shadowsocks {
            guard transport == .tcp, !vision else { throw NodeError.unsupported }
            value["method"] = method
        } else {
            var tls: [String: Any] = ["enabled": true]
            if !sni.isEmpty { tls["server_name"] = sni }
            if vision {
                guard kind == .vless, transport != .websocket else { throw NodeError.unsupported }
                value["flow"] = "xtls-rprx-vision"
            }
            switch transport {
            case .tcp: break
            case .websocket:
                var ws: [String: Any] = ["type": "ws"]
                if !path.isEmpty { ws["path"] = path }
                if !wsHost.isEmpty { ws["headers"] = ["Host": wsHost] }
                value["transport"] = ws
            case .reality:
                guard kind == .vless, !sni.isEmpty, !publicKey.isEmpty else { throw NodeError.invalid }
                var reality: [String: Any] = ["enabled": true, "public_key": publicKey]
                if !shortID.isEmpty { reality["short_id"] = shortID }
                tls["reality"] = reality
                tls["utls"] = ["enabled": true, "fingerprint": fingerprint] as [String: Any]
            }
            value["tls"] = tls
        }
        return value
    }
}
