// Two simulator-only bundle identities. The host relays only the wire and receipt.
#if targetEnvironment(simulator)
import SwiftUI
import Security

@main
struct DeliverySimulation: App {
    private let dir = FileManager.default.temporaryDirectory
    private let owner = UUID(uuidString: "d51b1510-c5c0-4de4-bce7-e69c9ca01c0b")!

    var body: some Scene {
        WindowGroup {
            Text("NodalRoute delivery check").task {
                do {
                    if Bundle.main.bundleIdentifier!.hasSuffix(".sender") {
                        try await send()
                    } else {
                        try receive()
                    }
                } catch {
                    try? Data("failed".utf8).write(to: dir.appending(path: "failed"))
                }
            }
        }
    }

    private func send() async throws {
        let example = "trojan://example@peer.test:443?security=tls&type=ws&path=%2Fsocket"
        let store = ProfileStore.shared
        var token: UUID?
        let input = NodeSource.text(Data(example.utf8))
        for i in 0..<ProfileStore.capacity {
            let added = try await store.perform(.save(input, 0), expected: token)!
            let name = String(repeating: "a", count: 63) + String(i)
            let named = try await store.perform(.rename(name), expected: added.id)!
            let preview = try await store.reviewLocal(LocalRequest(token: named.id, intent: .source(input, replacing: true)))
            token = try await store.applyLocal(preview.id, selected: 0, expected: named.id).id
        }
        guard let current = try await store.perform(.restore), current.directory.choices.count == ProfileStore.capacity,
              current.previous == 1, current.revision == 2 else { throw DeliveryError.rejected }
        let pending = try await store.prepareDelivery(expected: current.id, owner: owner)
        defer { SharedDeliveryKeys.shared.revoke(pending.id) }
        try pending.wire.write(to: dir.appending(path: "wire"), options: .atomic)
        for _ in 0..<250 {
            if let reply = try? Data(contentsOf: dir.appending(path: "receipt")) {
                guard pending.accepts(reply) else { throw DeliveryError.rejected }
                while let directory = try await store.profileDirectory() {
                    _ = try await store.perform(.clear, expected: directory.token)
                }
                try Data("verified".utf8).write(to: dir.appending(path: "passed"))
                return
            }
            try await Task.sleep(for: .milliseconds(100))
        }
        throw DeliveryError.unavailable
    }

    private func receive() throws {
        let group = Bundle.main.object(forInfoDictionaryKey: "SenderGroup") as! String
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.claycosmos.nodalroute.ios.profiles",
            kSecAttrAccount as String: "local",
            kSecAttrAccessGroup as String: group
        ]
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        guard status == errSecMissingEntitlement || status == errSecItemNotFound else {
            throw DeliveryError.invalid
        }
        let wire = try Data(contentsOf: dir.appending(path: "wire"))
        let receipt = try ConfigDelivery.validate(wire, owner: owner)
        guard (try? ConfigDelivery.validate(wire, owner: owner)) == nil else { throw DeliveryError.invalid }
        try receipt.write(to: dir.appending(path: "receipt"), options: .atomic)
    }
}
#endif
