import CryptoKit
import Foundation
import Security

enum ProfileError: Error, Equatable {
    case keychain, storage, damaged, incompatible, stale, unconfirmed, full, invalidName
}

protocol ProfileIndex: Sendable {
    func read() throws -> Data?
    func replace(_ data: Data?, existing: Bool) throws
}

// The app is the only writer. An item replacement publishes both references
// and their independent keys together. No extension access or cloud sync.
struct DeviceIndex: ProfileIndex {
    var account = "local"
    private func query() throws -> [String: Any] {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "NRPrivateGroup") as? String,
              !group.isEmpty, !group.contains("$") else { throw ProfileError.keychain }
        return [kSecAttrAccessGroup as String: group,
         kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "com.claycosmos.nodalroute.ios.profiles",
         kSecAttrAccount as String: account,
         kSecAttrSynchronizable as String: false]
    }

    func read() throws -> Data? {
        var fields = try query()
        fields[kSecReturnData as String] = true
        fields[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(fields as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else { throw ProfileError.keychain }
        return data
    }

    func replace(_ data: Data?, existing: Bool) throws {
        let query = try query()
        let status: OSStatus
        if let data {
            let fields: [String: Any] = [
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                kSecValueData as String: data
            ]
            if existing {
                status = SecItemUpdate(query as CFDictionary, fields as CFDictionary)
            } else {
                status = SecItemAdd(query.merging(fields) { _, new in new } as CFDictionary, nil)
            }
        } else {
            status = SecItemDelete(query as CFDictionary)
        }
        guard status == errSecSuccess else { throw ProfileError.keychain }
    }
}

struct ProfileChoice: Identifiable, Sendable {
    let id: UUID
    let name: String
}

struct ProfileDirectory: Sendable {
    let token: UUID
    let active: UUID
    let choices: [ProfileChoice]
    var name: String { choices.first { $0.id == active }?.name ?? "" }
}

struct SubscriptionRow: Identifiable, Sendable {
    let id: UUID
    let name: String
    let revision: UInt64
    let count: Int?
    let refresh: RefreshState?
}

struct ProfileSummary: Identifiable, Sendable {
    let directory: ProfileDirectory
    let snapshotID: UUID
    let id: UUID
    let revision: UInt64
    let previous: UInt64?
    let selected: Int
    let names: [String]
    let protocols: [String]
    let protocolLabel: String
    let recovered: Bool
    let subscriptionUpdated: Date?
    let favorites: Set<Int>
    let latency: [Int: LatencySample]
    let history: [Int: [LatencySample]]
    let refresh: RefreshState
    let metadataDamaged: Bool
    let policy: RoutePolicy
    let ruleChecks: [UUID: RuleCheck]

    var nextRule: (id: UUID, date: Date)? {
        guard policy.mode == .rule, !metadataDamaged else { return nil }
        return policy.sets.compactMap { item in
            item.nextCheck(after: ruleChecks[item.id]).map { (id: item.id, date: $0) }
        }.min { $0.date < $1.date }
    }
    var nextJob: Date? { [nextRefresh, nextRule?.date].compactMap { $0 }.min() }

    var nextRefresh: Date? { subscriptionUpdated.flatMap { refresh.due(since: $0) } }
}

actor ProfileStore {
    static let shared = ProfileStore(directory: URL.applicationSupportDirectory
        .appending(path: "NodeSnapshots", directoryHint: .isDirectory), index: DeviceIndex())

    private struct Reference: Codable, Equatable {
        let id: UUID
        let revision: UInt64
        let key: Data
        // Absent on legacy references where a sidecar could be optional.
        var requiresMetadata: Bool? = nil

        var context: Data { Data("NodalRoute.profile.1/\(id.uuidString)/\(revision)".utf8) }
        var filename: String { id.uuidString + ".nrs" }
    }

    private struct Head: Codable, Equatable {
        let schema: Int
        let current: Reference
        let previous: Reference?
    }

    private struct Entry: Codable, Equatable {
        let id: UUID
        var name: String
        var head: Head
    }

    // A single Keychain transaction covers the whole directory. Only the
    // foreground app can write it. The shared delivery group has no index.
    private struct Catalog: Codable, Equatable {
        let schema: Int
        var token: UUID
        var active: UUID
        var entries: [Entry]

        var directory: ProfileDirectory {
            ProfileDirectory(token: token, active: active,
                             choices: entries.map { ProfileChoice(id: $0.id, name: $0.name) })
        }

        func entry(_ id: UUID) throws -> Entry {
            guard let item = entries.first(where: { $0.id == id }) else { throw ProfileError.stale }
            return item
        }
    }

    static let capacity = 8

    private struct Snapshot: Codable, Equatable {
        let source: Data
        let selected: Int
        let configuration: String
        var subscription: SubscriptionSource? = nil
        var policy: RoutePolicy? = nil
    }

    enum Action: Sendable {
        case restore
        case save(NodeSource, Int)
        case applySubscription(UUID, Int, approveExtraction: Bool = false)
        case activate(UUID)
        case rename(String, target: UUID? = nil)
        case select(Int)
        case favorite(Int, Bool)
        case schedule(RefreshInterval)
        case policy(RoutePolicy)
        case rollback
        case clear
        case removeInactiveSubscription(UUID)
    }

    private var pending: (id: UUID, keys: any DeliveryKeys)?
    private let directory: URL
    private let index: any ProfileIndex
    private let load: @Sendable (NodeCompilation) throws -> Void

    init(directory: URL, index: any ProfileIndex,
         load: @escaping @Sendable (NodeCompilation) throws -> Void = { try $0.load() }) {
        self.directory = directory
        self.index = index
        self.load = load
    }

    private func head() throws -> Catalog? {
        guard let data = try index.read() else { return nil }
        let value: Catalog
        if let catalog = try? PropertyListDecoder().decode(Catalog.self, from: data), catalog.schema == 2 {
            value = catalog
        } else if let legacy = try? JSONDecoder().decode(Head.self, from: data), legacy.schema == 1 {
            let id = legacy.current.id
            value = Catalog(schema: 2, token: id, active: id, entries: [Entry(id: id, name: "#1", head: legacy)])
        } else { throw ProfileError.incompatible }
        let ids = Set(value.entries.map(\.id))
        guard ids.count == value.entries.count, ids.count <= Self.capacity, ids.contains(value.active)
        else { throw ProfileError.incompatible }
        var refs = Set<UUID>()
        for entry in value.entries {
            let item = entry.head
            guard item.schema == 1, !entry.name.isEmpty, entry.name.utf8.count <= 64,
                  item.current.revision > 0, item.current.key.count == 32,
                  refs.insert(item.current.id).inserted else { throw ProfileError.incompatible }
            if let back = item.previous {
                guard refs.insert(back.id).inserted, back.key.count == 32,
                      back.revision > 0, back.revision < item.current.revision
                else { throw ProfileError.incompatible }
            }
        }
        return value
    }

    private func publish(_ next: Catalog?, replacing old: Catalog?) throws {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        let data = try next.map { try encoder.encode($0) }
        guard try head() == old else { throw ProfileError.stale }
        if let pending {
            pending.keys.revoke(pending.id)
            self.pending = nil
        }
        fetching = nil
        candidate = nil
        try index.replace(data, existing: old != nil)
        localDraft = nil
        desktop = nil
        backup = nil
        // On uncertain read-back keep every encrypted file until the next
        // successful restore. The new key may already be authoritative.
        do {
            guard try head() == next else { throw ProfileError.unconfirmed }
        } catch { throw ProfileError.unconfirmed }
        cleanup(keeping: next)
    }

    private func cleanup(keeping catalog: Catalog?) {
        let keep = Set((catalog?.entries ?? []).flatMap {
            [$0.head.current.filename, $0.head.previous?.filename].compactMap { $0 }
        })
        let current = Set((catalog?.entries ?? []).map { $0.head.current.id })
        let files = try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
        for url in files ?? [] {
            guard let id = UUID(uuidString: url.deletingPathExtension().lastPathComponent) else { continue }
            if (url.pathExtension == "nrs" && !keep.contains(url.lastPathComponent)) ||
                (url.pathExtension == "nrm" && !current.contains(id)) {
                try? FileManager.default.removeItem(at: url)
            }
        }
    }

    // JSON encodes both the raw body and reviewed list as base64 in an
    // extracted snapshot. Leave room for escaping, URL, config and AEAD.
    private static let snapshotLimit = 1024 * 1024

    private func open(_ ref: Reference) throws -> Snapshot {
        let data: Data
        do {
            let file = try FileHandle(forReadingFrom: directory.appending(path: ref.filename))
            defer { try? file.close() }
            data = try file.read(upToCount: Self.snapshotLimit + 1) ?? Data()
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile {
            throw ProfileError.damaged
        } catch { throw ProfileError.storage }
        guard data.count <= Self.snapshotLimit,
              let sealed = try? AES.GCM.SealedBox(combined: data),
              let bytes = try? AES.GCM.open(sealed, using: SymmetricKey(data: ref.key),
                                            authenticating: ref.context),
              let snapshot = try? JSONDecoder().decode(Snapshot.self, from: bytes)
        else { throw ProfileError.damaged }
        return snapshot
    }

    private func stage(_ snapshot: Snapshot, revision: UInt64) throws -> Reference {
        let key = SymmetricKey(size: .bits256)
        let ref = Reference(id: UUID(), revision: revision, key: key.withUnsafeBytes { Data($0) },
                            requiresMetadata: snapshot.policy?.sets.contains { $0.interval != nil } == true ? true : nil)
        do {
            var folder = directory
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            var flags = URLResourceValues()
            flags.isExcludedFromBackup = true
            try folder.setResourceValues(flags)
            let bytes = try JSONEncoder().encode(snapshot)
            let box = try AES.GCM.seal(bytes, using: key, authenticating: ref.context)
            guard let data = box.combined, data.count <= Self.snapshotLimit else { throw ProfileError.storage }
            let path = directory.appending(path: ref.filename)
            #if os(iOS)
            try data.write(to: path, options: [.atomic, .completeFileProtection])
            #else
            try data.write(to: path, options: .atomic)
            #endif
            guard try open(ref) == snapshot else { throw ProfileError.storage }
            return ref
        } catch { throw ProfileError.storage }
    }

    private func checked(_ snapshot: Snapshot) throws -> NodeCompilation {
        guard let node = try? NodeCompilation.compile(snapshot.source, selected: snapshot.selected),
              node.config.utf8.elementsEqual(snapshot.configuration.utf8)
        else { throw ProfileError.incompatible }
        if let policy = snapshot.policy {
            do { try policy.check(node, source: snapshot.source) } catch { throw ProfileError.incompatible }
        }
        do { try load(node) } catch { throw ProfileError.damaged }
        return node
    }

    // Metadata follows the current profile, independently of the two content
    // versions. Bind the sidecar to its reference in a separate AEAD domain.
    private struct Metadata: Codable, Equatable {
        var damaged: Bool?
        var ruleChecks: [UUID: RuleCheck]?
        var refresh = RefreshState()
        // Indices are meaningful only within this authenticated snapshot.
        // Credential-derived matching digests never go into the sidecar.
        var favorites = Set<Int>()
        var latency = [Int: LatencySample]()
        var history: [Int: [LatencySample]]?

        func recent(at now: Date) -> [Int: [LatencySample]] {
            var rows = history ?? [:]
            // A pre-history profile can still have its most recent observation.
            for (index, sample) in latency where rows[index] == nil { rows[index] = [sample] }
            return rows.compactMapValues {
                let valid = NodeQuality($0, at: now).samples
                return valid.isEmpty ? nil : valid
            }
        }

        mutating func remap(from previous: NodeCompilation, to next: NodeCompilation) {
            let old = Dictionary(grouping: previous.identities.indices, by: { previous.identities[$0] })
            let new = Dictionary(grouping: next.identities.indices, by: { next.identities[$0] })
            var stars = Set<Int>()
            var samples = [Int: LatencySample]()
            var histories = [Int: [LatencySample]]()
            for (key, positions) in old {
                guard positions.count == 1, let matches = new[key], matches.count == 1 else { continue }
                if favorites.contains(positions[0]) { stars.insert(matches[0]) }
                samples[matches[0]] = latency[positions[0]]
                histories[matches[0]] = history?[positions[0]]
            }
            favorites = stars
            latency = samples
            history = histories
        }
    }

    // Bounded pending previews for eight rule sets plus the existing history.
    private static let metadataLimit = 256 * 1024

    private func metadataPath(_ ref: Reference) -> URL {
        directory.appending(path: ref.id.uuidString + ".nrm")
    }

    private func metadataKey(_ ref: Reference) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ref.key),
                               info: Data("NodalRoute.metadata.v1".utf8), outputByteCount: 32)
    }

    private func metadata(_ ref: Reference) throws -> Metadata {
        do {
            let file = try FileHandle(forReadingFrom: metadataPath(ref))
            defer { try? file.close() }
            guard let data = try file.read(upToCount: Self.metadataLimit + 1), data.count <= Self.metadataLimit,
                  let box = try? AES.GCM.SealedBox(combined: data),
                  let bytes = try? AES.GCM.open(box, using: metadataKey(ref), authenticating: ref.context),
                  let value = try? JSONDecoder().decode(Metadata.self, from: bytes)
            else {
                // An unreadable cache must never prevent a verified profile
                // from loading or silently opt the user into network access.
                return Metadata(damaged: true)
            }
            return value
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile {
            return ref.requiresMetadata == true ? Metadata(damaged: true) : Metadata()
        } catch { throw ProfileError.storage }
    }

    private func writeMetadata(_ value: Metadata, for ref: Reference) throws {
        // A new favorite or measurement cannot restore trust in a lost schedule.
        do {
            let data = try JSONEncoder().encode(value)
            let box = try AES.GCM.seal(data, using: metadataKey(ref), authenticating: ref.context)
            guard let bytes = box.combined, bytes.count <= Self.metadataLimit else { throw ProfileError.storage }
            #if os(iOS)
            try bytes.write(to: metadataPath(ref), options: [.atomic, .completeFileProtection])
            #else
            try bytes.write(to: metadataPath(ref), options: .atomic)
            #endif
            guard try metadata(ref) == value else { throw ProfileError.storage }
        } catch { throw ProfileError.storage }
    }

    private func editMetadata(expected: UUID, _ change: (inout Metadata, NodeCompilation, Snapshot) throws -> Void) throws -> ProfileSummary {
        guard let old = try head(), old.token == expected else { throw ProfileError.stale }
        let ref = try old.entry(old.active).head.current
        let saved = try open(ref)
        let node = try NodeCompilation.compile(saved.source, selected: saved.selected)
        var value = try metadata(ref)
        value.latency = value.latency.filter { $0.value.valid(at: Date()) }
        try change(&value, node, saved)
        guard try head() == old else { throw ProfileError.stale }
        try writeMetadata(value, for: ref)
        return try summary(old, saved, node)
    }

    func setFavorite(_ favorite: Bool, index: Int, expected: UUID) throws -> ProfileSummary {
        try editMetadata(expected: expected) { value, node, _ in
            guard node.identities.indices.contains(index) else { throw NodeError.invalid }
            if favorite { value.favorites.insert(index) } else { value.favorites.remove(index) }
        }
    }

    func setRefresh(_ interval: RefreshInterval, expected: UUID) throws -> ProfileSummary {
        let result = try editMetadata(expected: expected) { value, _, saved in
            guard saved.subscription != nil else { throw SubscriptionError.address }
            guard value.damaged != true || interval == .off else { throw ProfileError.damaged }
            value.refresh.interval = interval
        }
        fetching = nil
        candidate = nil
        return result
    }

    func currentSummary(expected: UUID) throws -> ProfileSummary {
        guard let old = try head(), old.token == expected else { throw ProfileError.stale }
        let saved = try open(old.entry(old.active).head.current)
        return try summary(old, saved, NodeCompilation.compile(saved.source, selected: saved.selected))
    }

    private func summary(_ catalog: Catalog, _ snapshot: Snapshot, _ node: NodeCompilation,
                         recovered: Bool = false) throws -> ProfileSummary {
        let item = try catalog.entry(catalog.active).head
        let meta = try metadata(item.current)
        let favorites = meta.favorites.intersection(node.names.indices)
        let now = Date()
        let latency = meta.latency.filter { node.names.indices.contains($0.key) && $0.value.valid(at: now) }
        let policy = snapshot.policy ?? RoutePolicy()
        return ProfileSummary(directory: catalog.directory, snapshotID: item.current.id,
                              id: catalog.token, revision: item.current.revision,
                              previous: item.previous?.revision, selected: snapshot.selected,
                              names: node.names, protocols: node.protocols, protocolLabel: node.protocolLabel, recovered: recovered,
                              subscriptionUpdated: snapshot.subscription?.updated, favorites: favorites,
                              latency: latency, history: meta.recent(at: now), refresh: meta.refresh, metadataDamaged: meta.damaged == true,
                              policy: meta.damaged == true ? policy.withoutAutomation : policy, ruleChecks: meta.ruleChecks ?? [:])
    }

    private func commit(_ snapshot: Snapshot, node: NodeCompilation, old: Catalog?,
                        target: UUID?, recovery: Bool = false, update: RefreshState? = nil, rollback: Bool = false,
                        ruleUpdate: (UUID, RuleCheck)? = nil, imported: ProfileBackup? = nil,
                        explicitPolicy: Bool = false) throws -> ProfileSummary {
        let previous = try target.map { id -> Head in
            guard let old else { throw ProfileError.stale }
            return try old.entry(id).head
        }
        var snapshot = snapshot
        if !rollback, !recovery, let previous, snapshot.policy == nil {
            let prior = try open(previous.current)
            snapshot.policy = prior.policy
            if prior.source != snapshot.source, prior.policy?.groups.isEmpty == false {
                let original = try NodeCompilation.compile(prior.source, selected: prior.selected)
                try snapshot.policy?.remap(from: original.identities, to: node.identities)
            }
        }
        var meta = try previous.map { try metadata($0.current) } ?? Metadata()
        if rollback || recovery || (meta.damaged == true && !explicitPolicy) {
            snapshot.policy = snapshot.policy?.withoutAutomation
        }
        meta.damaged = nil
        try snapshot.policy?.check(node, source: snapshot.source)
        let revision = previous?.current.revision ?? 0
        guard revision < UInt64.max else { throw ProfileError.incompatible }
        let id = target ?? UUID()
        var next = old ?? Catalog(schema: 2, token: UUID(), active: id, entries: [])
        if target == nil && next.entries.count >= Self.capacity { throw ProfileError.full }
        if let imported { meta.favorites = imported.favorites }
        let now = Date()
        if rollback || recovery {
            meta.ruleChecks = nil
        } else if let previous, meta.ruleChecks != nil {
            let oldSets = try open(previous.current).policy?.sets ?? []
            meta.ruleChecks = meta.ruleChecks?.filter { id, _ in
                guard let before = oldSets.first(where: { $0.id == id }) else { return false }
                return snapshot.policy?.sets.contains(before) == true
            }
        }
        if let (id, result) = ruleUpdate {
            if meta.ruleChecks == nil { meta.ruleChecks = [:] }
            meta.ruleChecks?[id] = result
        }
        let recent = meta.recent(at: now)
        meta.history = recent.isEmpty ? nil : recent
        meta.latency = meta.latency.filter { $0.value.valid(at: now) }
        if recovery {
            meta.favorites.removeAll()
            meta.latency.removeAll()
            meta.history = nil
        } else if let previous, !meta.favorites.isEmpty || meta.history != nil || !meta.latency.isEmpty {
            let prior = try open(previous.current)
            if prior.source != snapshot.source {
                let before = try NodeCompilation.compile(prior.source, selected: prior.selected)
                meta.remap(from: before, to: node)
            }
        }
        if let update { meta.refresh = update }
        if snapshot.subscription == nil { meta.refresh = RefreshState() }
        if rollback || recovery {
            // Explicit recovery must not be undone by a timer on the next launch.
            if snapshot.subscription != nil {
                meta.refresh.record(.updated, at: now, origin: .restored)
                meta.refresh.checked = nil
            }
            meta.refresh.interval = .off
            meta.refresh.outcome = nil
            meta.refresh.attempt = nil
        }
        // A targeted subscription edit must not implicitly activate that profile.
        // Validate the active result before publishing any change.
        var retained: (Snapshot, NodeCompilation)?
        if update != nil, let target, let old, target != old.active {
            let saved = try open(old.entry(old.active).head.current)
            retained = (saved, try checked(saved))
        }
        let ref = try stage(snapshot, revision: revision + 1)
        let item = Head(schema: 1, current: ref, previous: recovery ? nil : previous?.current)
        next.token = ref.id
        if retained == nil { next.active = id }
        if let position = next.entries.firstIndex(where: { $0.id == id }) {
            next.entries[position].head = item
        } else {
            var number = 1
            while next.entries.contains(where: { $0.name == "#\(number)" }) { number += 1 }
            let preferred = imported?.name
            let name = preferred.flatMap { n in next.entries.contains { $0.name.lowercased() == n.lowercased() } ? nil : n }
            next.entries.append(Entry(id: id, name: name ?? "#\(number)", head: item))
        }
        do {
            if meta != Metadata() || ref.requiresMetadata == true { try writeMetadata(meta, for: ref) }
            try publish(next, replacing: old)
        } catch {
            do {
                if try head() == old {
                    try? FileManager.default.removeItem(at: directory.appending(path: ref.filename))
                    try? FileManager.default.removeItem(at: metadataPath(ref))
                }
            } catch { /* Reconcile orphans on the next verified restore. */ }
            throw error
        }
        if let retained { return try summary(next, retained.0, retained.1) }
        return try summary(next, snapshot, node, recovered: recovery)
    }

    // Only the actor owns a pending response. A new fetch or a committed
    // edit invalidates every earlier preview, including an in-flight fetch.
    private struct Candidate {
        let id: UUID
        let token: UUID?
        let target: UUID?
        let source: Data
        let subscription: SubscriptionSource
        let refresh: RefreshState
    }

    private var backup: (id: UUID, token: UUID?, contents: ProfileBackup)?

    private var desktop: (id: UUID, token: UUID?, items: [ProfileBackup.DesktopItem])?

    func reviewDesktop(_ input: NodeSource, expected: UUID?, password: String) throws -> DesktopSelection {
        desktop = nil
        backup = nil
        guard try head()?.token == expected else { throw ProfileError.stale }
        let rows = try ProfileBackup.desktopItems(input.read(limit: ProfileBackup.desktopLimit), password: password)
        try Task.checkCancellation()
        let id = UUID()
        desktop = (id, expected, rows)
        return DesktopSelection(id: id, names: rows.map { String($0.name.prefix(64)) })
    }

    func desktopProfile(_ id: UUID, row: Int, expected: UUID?) throws -> BackupPreview {
        guard let desktop, desktop.id == id, desktop.token == expected,
              desktop.items.indices.contains(row) else { throw ProfileError.stale }
        let record = desktop.items[row]
        let source = Data(record.raw.utf8)
        let node = try NodeCompilation.compile(source)
        let value = ProfileBackup(source: source, selected: 0, identities: node.identities, policy: RoutePolicy(),
                                  subscription: nil, favorites: [], name: record.name)
        let preview = try reviewPortable(value, expected: expected)
        self.desktop = nil
        return preview
    }

    func exportBackup(expected: UUID, password: String, desktop: Bool = false) throws -> Data {
        guard let old = try head(), old.token == expected else { throw ProfileError.stale }
        let item = try old.entry(old.active)
        let snapshot = try open(item.head.current)
        let node = try checked(snapshot)
        let meta = try metadata(item.head.current)
        let portable = ProfileBackup(source: snapshot.source, selected: snapshot.selected, identities: node.identities,
                                     policy: snapshot.policy ?? RoutePolicy(), subscription: snapshot.subscription?.address,
                                     favorites: meta.favorites.intersection(node.names.indices), name: item.name)
        let data = try desktop ? portable.desktopData(password: password) : portable.seal(password: password)
        try Task.checkCancellation()
        guard try head() == old else { throw ProfileError.stale }
        return data
    }

    func reviewBackup(_ source: NodeSource, password: String, expected: UUID?) throws -> BackupPreview {
        backup = nil
        let old = try head()
        guard old?.token == expected else { throw ProfileError.stale }
        guard (old?.entries.count ?? 0) < Self.capacity else { throw ProfileError.full }
        let data = try source.read(limit: ProfileBackup.limit)
        let value = try ProfileBackup.open(data, password: password)
        return try reviewPortable(value, expected: expected)
    }

    private func reviewPortable(_ value: ProfileBackup, expected: UUID?) throws -> BackupPreview {
        let old = try head()
        guard old?.token == expected else { throw ProfileError.stale }
        guard (old?.entries.count ?? 0) < Self.capacity else { throw ProfileError.full }
        let node = try NodeCompilation.compile(value.source, selected: value.selected)
        guard value.identities == node.identities, value.favorites.allSatisfy(node.names.indices.contains),
              !value.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, value.name.utf8.count <= 64,
              value.name.rangeOfCharacter(from: .controlCharacters) == nil else { throw ProfileError.incompatible }
        if let url = value.subscription { _ = try SubscriptionSource.validatedURL(url) }
        let policy = value.policy.withoutAutomation
        try policy.check(node, source: value.source)
        try Task.checkCancellation()
        guard try head() == old else { throw ProfileError.stale }
        let id = UUID()
        backup = (id, expected, ProfileBackup(source: value.source, selected: value.selected, identities: node.identities,
                                              policy: policy, subscription: value.subscription, favorites: value.favorites, name: value.name))
        return BackupPreview(id: id, nodes: node.names.count, groups: policy.groups.count, sets: policy.sets.count,
                             rules: policy.effective.count, direct: policy.rules.contains { $0.action == .direct },
                             subscription: value.subscription != nil, mode: policy.mode, dns: policy.dns)
    }

    func discardBackup(_ id: UUID) {
        if desktop?.id == id { desktop = nil }
        if backup?.id == id { backup = nil }
    }

    func importBackup(_ id: UUID, expected: UUID?) throws -> ProfileSummary {
        guard let staged = backup, staged.id == id else { throw ProfileError.stale }
        let old = try head()
        guard old?.token == expected, staged.token == expected else { throw ProfileError.stale }
        let value = staged.contents
        let node = try NodeCompilation.compile(value.source, selected: value.selected)
        let saved = Snapshot(source: value.source, selected: value.selected, configuration: node.config,
                             subscription: value.subscription.map { SubscriptionSource(address: $0, updated: Date()) },
                             policy: value.policy)
        try Task.checkCancellation()
        return try commit(saved, node: node, old: old, target: nil, imported: value)
    }

    private var candidate: Candidate?
    private struct LocalDraft {
        let id: UUID
        let token: UUID?
        let target: UUID?
        let source: Data
        let policy: RoutePolicy?
    }
    private var localDraft: LocalDraft?
    private var fetching: UUID?
    private var measuring = false
    private var ruleRequest: UUID?

    func discardPreview(_ id: UUID) {
        if candidate?.id == id { candidate = nil }
    }

    func previewSubscription(address: String?, expected: UUID?,
                             fetch: @Sendable (URL) async throws -> Data) async throws -> SubscriptionPreview {
        try await reviewSubscription(address: address, expected: expected) { url in
            SubscriptionDownload(data: try await fetch(url))
        }
    }

    typealias Download = @Sendable (URL) async throws -> SubscriptionDownload

    func subscriptions(expected: UUID) throws -> [SubscriptionRow] {
        guard let catalog = try head(), catalog.token == expected else { throw ProfileError.stale }
        return catalog.entries.compactMap { entry in
            let ref = entry.head.current
            do {
                let saved = try open(ref)
                guard saved.subscription != nil else { return nil }
                let node = try NodeCompilation.compile(saved.source, selected: saved.selected)
                let meta = try metadata(ref)
                return SubscriptionRow(id: entry.id, name: entry.name, revision: ref.revision,
                    count: node.names.count, refresh: meta.damaged == true ? nil : meta.refresh)
            } catch {
                return SubscriptionRow(id: entry.id, name: entry.name, revision: ref.revision,
                                       count: nil, refresh: nil)
            }
        }
    }

    func reviewSubscription(address: String?, expected: UUID?, target: UUID? = nil, now: Date = Date(),
                            automatic: Bool = false,
                            fetch: Download = SubscriptionClient.fetch) async throws -> SubscriptionPreview {
        let old = try head()
        guard old?.token == expected else { throw ProfileError.stale }
        let prior: Snapshot?
        let url: URL
        let destination = target ?? (address == nil ? old?.active : nil)
        if let address, destination == nil {
            guard (old?.entries.count ?? 0) < Self.capacity else { throw ProfileError.full }
            prior = nil
            url = try SubscriptionSource.validatedURL(address)
        } else {
            guard let old, let destination else { throw ProfileError.stale }
            let saved = try open(old.entry(destination).head.current)
            guard let subscription = saved.subscription else { throw SubscriptionError.address }
            url = try SubscriptionSource.validatedURL(address ?? subscription.address)
            prior = saved
        }
        let id = UUID()
        fetching = id
        candidate = nil
        defer { if fetching == id { fetching = nil } }
        try Task.checkCancellation()
        let changedURL = prior != nil && prior?.subscription?.address != url.absoluteString
        let origin: RefreshEvent.Origin = prior == nil ? .imported : changedURL ? .edited : automatic ? .automatic : .manual
        do {
            let response = try await fetch(url)
            try Task.checkCancellation()
            guard fetching == id, try head() == old else { throw ProfileError.stale }
            return try preparePreview(id: id, response: response, url: url, old: old, prior: prior,
                                      destination: destination, origin: origin, now: now)
        } catch SubscriptionError.unchanged { throw SubscriptionError.unchanged }
          catch is CancellationError { throw CancellationError() }
          catch {
            try Task.checkCancellation()
            guard fetching == id, try head() == old else { throw ProfileError.stale }
            // An uncommitted replacement link cannot affect the saved schedule or quota.
            if !automatic, !changedURL, let destination, let old, !(error is ProfileError) {
                let ref = try old.entry(destination).head.current
                var meta = try metadata(ref)
                meta.refresh.record(.failed, at: now)
                try writeMetadata(meta, for: ref)
            }
            throw error
        }
    }

    private func preparePreview(id: UUID, response: SubscriptionDownload, url: URL, old: Catalog?,
                                prior: Snapshot?, destination: UUID?, origin: RefreshEvent.Origin,
                                now: Date) throws -> SubscriptionPreview {
        let data = response.data
        try Task.checkCancellation()
        var refresh = RefreshState()
        if let prior, let old, let destination {
            let ref = try old.entry(destination).head.current
            var meta = try metadata(ref)
            if origin != .edited, (prior.subscription?.original ?? prior.source) == data {
                meta.refresh.record(.current, at: now, usage: response.usage, origin: origin)
                try writeMetadata(meta, for: ref)
                throw SubscriptionError.unchanged
            }
            refresh = meta.refresh
        }
        if origin == .edited { refresh.interval = .off }
        let catalog: NodeCompilation
        var extraction: NodeCompilation.Extraction?
        var source = data
        do {
            catalog = try NodeCompilation.compile(data)
        } catch let error as NodeError where error == .unsupported || error == .invalid {
            let draft = try NodeCompilation.extract(data)
            source = Data(draft.source.utf8)
            catalog = try NodeCompilation.compile(source)
            extraction = draft
        }
        let (selection, added, removed) = catalog.changes(
            from: try prior.map { try checked($0) }, selected: prior?.selected ?? 0)
        try Task.checkCancellation()
        refresh.record(.updated, at: now, usage: response.usage, origin: origin, added: added, removed: removed)
        candidate = Candidate(id: id, token: old?.token, target: destination, source: source,
                              subscription: SubscriptionSource(address: url.absoluteString, updated: now,
                                                               original: extraction == nil ? nil : data), refresh: refresh)
        return SubscriptionPreview(id: id, names: catalog.names, protocols: catalog.protocols,
                                   skipped: extraction?.skipped ?? 0, clash: extraction?.clash ?? false,
                                   singbox: extraction?.singbox ?? false, options: extraction?.options ?? 0,
                                   malformed: extraction?.malformed ?? 0, selection: selection,
                                   added: added, removed: removed, updating: prior != nil, usage: response.usage)
    }

    // One due resource per wake. Never apply a stale download or supersede
    // an existing subscription preview. Manual and automatic loads share limits.
    func refreshRuleIfDue(expected: UUID, now: Date = Date(),
                          fetch: Download = { try await SubscriptionClient.download($0, configuration: .ephemeral,
                                                                                    limit: MobileRuleSet.byteLimit) }) async throws -> ProfileSummary? {
        guard let catalog = try head(), catalog.token == expected else { throw ProfileError.stale }
        guard candidate == nil, fetching == nil, localDraft == nil, backup == nil, desktop == nil, !measuring else { return nil }
        let ref = try catalog.entry(catalog.active).head.current
        var saved = try open(ref)
        let node = try NodeCompilation.compile(saved.source, selected: saved.selected)
        let summary = try summary(catalog, saved, node)
        var policy = summary.policy
        guard let due = summary.nextRule, due.date <= now,
              let index = policy.sets.firstIndex(where: { $0.id == due.id }),
              let address = policy.sets[index].address else { return nil }
        let before = policy.sets[index]
        let job = UUID()
        ruleRequest = job
        defer { if ruleRequest == job { ruleRequest = nil } }
        var change: MobileRuleSet?
        do {
            try Task.checkCancellation()
            let response = try await fetch(SubscriptionSource.validatedURL(address))
            change = try before.updated(with: response.data)
        } catch is CancellationError { throw CancellationError() }
          catch { change = nil }
        try Task.checkCancellation()
        guard job == ruleRequest, try head() == catalog, candidate == nil, fetching == nil,
              localDraft == nil, backup == nil, desktop == nil, !measuring else { throw ProfileError.stale }
        let latest = try metadata(ref)
        guard latest.damaged != true, latest.ruleChecks?[before.id] == summary.ruleChecks[before.id]
        else { throw ProfileError.stale }

        var result = RuleCheck(checked: now, outcome: .failed, pending: summary.ruleChecks[before.id]?.pending)
        if let change {
            if before.text == change.text {
                result = RuleCheck(checked: now, outcome: .current)
            } else {
                policy.sets[index] = change
                let diff = RuleDiff(old: before.text, new: change.text)
                // Even additions may shadow a later exception. Require an
                // explicit opt-in, append-only blocking and a clean audit.
                if before.appendBlocks == true, before.rules.first?.action == .block, diff.onlyAppended,
                   policy.rules.count + policy.sets.flatMap(\.rules).count <= RoutePolicy.limit,
                   (try? policy.conflicts().isEmpty) == true,
                   (try? policy.check(node, source: saved.source)) != nil {
                    saved.policy = policy
                    try Task.checkCancellation()
                    return try commit(saved, node: node, old: catalog, target: catalog.active,
                                      ruleUpdate: (before.id, RuleCheck(checked: now, outcome: .updated)))
                }
                result = RuleCheck(checked: now, outcome: .review, pending: change.text)
            }
        }
        return try editMetadata(expected: expected) { meta, _, _ in
            if meta.ruleChecks == nil { meta.ruleChecks = [:] }
            meta.ruleChecks?[before.id] = result
        }
    }

    /// Only the visible profile is eligible. Never supersede an interactive
    /// preview or approve a destructive/extracted list on the user's behalf.
    func refreshIfDue(expected: UUID, now: Date = Date(),
                      fetch: Download = SubscriptionClient.fetch) async throws -> ProfileSummary? {
        guard let old = try head(), old.token == expected else { throw ProfileError.stale }
        guard candidate == nil, fetching == nil, localDraft == nil, backup == nil, desktop == nil, !measuring else { return nil }
        let ref = try old.entry(old.active).head.current
        let original = try open(ref)
        let stored = try metadata(ref)
        guard stored.damaged != true else { return nil }
        let state = stored.refresh
        guard let source = original.subscription, let due = state.due(since: source.updated), due <= now else { return nil }
        do {
            let preview = try await reviewSubscription(address: nil, expected: expected, now: now, automatic: true, fetch: fetch)
            defer { discardPreview(preview.id) }
            try Task.checkCancellation()
            guard localDraft == nil, backup == nil, desktop == nil, !measuring,
                  try head() == old, try metadata(ref).refresh == state else { throw ProfileError.stale }
            guard !preview.needsConsent, preview.removed == 0, let selected = preview.selection else {
                return try editMetadata(expected: expected) { value, _, _ in
                    value.refresh.record(.review, at: now, usage: preview.usage, origin: .automatic,
                                         added: preview.added, removed: preview.removed)
                }
            }
            return try perform(.applySubscription(preview.id, selected), expected: expected)
        } catch SubscriptionError.unchanged {
            return try currentSummary(expected: expected)
        } catch is CancellationError { throw CancellationError() }
          catch let error as ProfileError { throw error }
          catch {
            try Task.checkCancellation()
            guard try head() == old, try metadata(ref).refresh == state,
                  candidate == nil, fetching == nil else { throw ProfileError.stale }
            return try editMetadata(expected: expected) { value, _, _ in
                value.refresh.record(.failed, at: now, origin: .automatic)
            }
        }
    }

    enum LatencyEvent: Sendable {
        case started(Int)
        case finished(Int, Int)
    }

    typealias Measure = @Sendable (NodeCompilation) async throws -> Int

    func latency(index: Int, expected: UUID, measure: @escaping Measure = NodeCompilation.measure) async throws -> Int {
        let results = try await latencies(indices: [index], expected: expected, measure: measure)
        guard let ms = results[index], ms > 0 else { throw SubscriptionError.latency }
        return ms
    }

    // Merge into the latest sidecar each time. Favorites or refresh settings may
    // have changed while a worker was measuring. Never write to a new catalog.
    private func flushSamples(_ pending: inout [Int: LatencySample], catalog: Catalog) throws {
        guard !pending.isEmpty else { return }
        guard try head() == catalog else { throw ProfileError.stale }
        let ref = try catalog.entry(catalog.active).head.current
        var meta = try metadata(ref)
        var rows = meta.recent(at: Date())
        for (index, sample) in pending {
            rows[index] = Array(([sample] + (rows[index] ?? [])).prefix(NodeQuality.limit))
            meta.latency[index] = sample
        }
        meta.history = rows
        pending.removeAll(keepingCapacity: true)
        try writeMetadata(meta, for: ref)
    }

    // Resolve the confirmed indices against a single encrypted snapshot. Keep
    // the queue here so a stale edit or cancellation stops admission immediately.
    @discardableResult
    func latencies(indices: [Int], expected: UUID,
                   measure: @escaping Measure = NodeCompilation.measure,
                   progress: @MainActor @Sendable (LatencyEvent) async -> Void = { _ in }) async throws -> [Int: Int] {
        guard let catalog = try head(), catalog.token == expected else { throw ProfileError.stale }
        guard !measuring else { throw SubscriptionError.latency }
        measuring = true
        defer { measuring = false }
        try Task.checkCancellation()
        let saved = try open(catalog.entry(catalog.active).head.current)
        let current = try NodeCompilation.compile(saved.source, selected: saved.selected)
        guard current.config.utf8.elementsEqual(saved.configuration.utf8) else { throw ProfileError.incompatible }
        guard !indices.isEmpty, indices.count <= current.names.count, Set(indices).count == indices.count,
              indices.allSatisfy(current.names.indices.contains) else { throw NodeError.invalid }

        return try await withThrowingTaskGroup(of: (Int, Int).self) { group in
            var results = [Int: Int]()
            var next = 0
            var pending = [Int: LatencySample]()
            do {
                while results.count < indices.count {
                    while next < indices.count && next - results.count < 2 {
                        let index = indices[next]
                        try Task.checkCancellation()
                        await progress(.started(index))
                        try Task.checkCancellation()
                        guard try head() == catalog else { throw ProfileError.stale }
                        let node = index == saved.selected ? current : try NodeCompilation.compile(saved.source, selected: index)
                        group.addTask {
                            try Task.checkCancellation()
                            do {
                                let ms = try await measure(node)
                                try Task.checkCancellation()
                                return (index, max(0, ms))
                            } catch is CancellationError { throw CancellationError() }
                              catch SubscriptionError.latency { return (index, 0) }
                        }
                        next += 1
                    }
                    guard let (index, ms) = try await group.next() else { throw SubscriptionError.latency }
                    try Task.checkCancellation()
                    guard try head() == catalog else { throw ProfileError.stale }
                    pending[index] = LatencySample(milliseconds: ms, date: Date())
                    results[index] = ms
                    if pending.count == 8 || results.count == indices.count {
                        try flushSamples(&pending, catalog: catalog)
                    }
                    await progress(.finished(index, ms))
                }
                try Task.checkCancellation()
                guard try head() == catalog else { throw ProfileError.stale }
            } catch {
                group.cancelAll()
                // Keep finished samples on Stop, including a partial final batch.
                try flushSamples(&pending, catalog: catalog)
                throw error
            }
            return results
        }
    }

    func profileDirectory() throws -> ProfileDirectory? { try head()?.directory }

    struct RoutingPlan: Sendable {
        fileprivate let token: UUID
        fileprivate let snapshot: UUID
        fileprivate let config: Data
        let choices: [Int]
    }

    // A connection uses one frozen decision for both receipt and startup.
    // Only explicit VPN consent can reach the live measurement path.
    func resolveRoutes(expected: UUID, snapshot: UUID, switching: Bool = false,
                       incumbents: [Int]? = nil, measure: @escaping Measure = NodeCompilation.measure) async throws -> RoutingPlan {
        guard let catalog = try head(), catalog.token == expected,
              try catalog.entry(catalog.active).head.current.id == snapshot else { throw VPNFailure.changed }
        let saved = try open(catalog.entry(catalog.active).head.current)
        let current = try checked(saved)
        let policy = saved.policy ?? RoutePolicy()
        var candidates = Set(policy.required.filter { $0.strategy != .manual }.flatMap(\.members))
        if switching {
            if policy.primary == nil { candidates.insert(saved.selected) }
            for group in policy.required where group.strategy == .manual {
                if let fixed = group.members.first { candidates.insert(fixed) }
            }
        }
        let indices = candidates.sorted()
        let samples = indices.isEmpty ? [:] : try await latencies(indices: indices, expected: expected, measure: measure)
        try Task.checkCancellation()
        guard try head() == catalog else { throw VPNFailure.changed }
        var scores: [Int: Int] = [:]
        if policy.required.contains(where: { $0.strategy == .quality }) {
            let now = Date()
            let history = try metadata(catalog.entry(catalog.active).head.current).recent(at: now)
            scores = history.compactMapValues { NodeQuality($0, at: now).score }
        }
        let choices = try policy.required.enumerated().map { offset, group in
            let incumbent = incumbents?.count == policy.required.count ? incumbents?[offset] : nil
            return try group.resolve(samples, incumbent: incumbent, scores: scores)
        }
        if switching {
            guard policy.primary != nil || (samples[saved.selected] ?? 0) > 0,
                  choices.allSatisfy({ (samples[$0] ?? 0) > 0 }) else { throw VPNFailure.selection }
        }
        let nodes = try choices.map {
            $0 == saved.selected ? current : try NodeCompilation.compile(saved.source, selected: $0)
        }
        let base = policy.primary == nil ? current : nodes[0]
        let data = try policy.configuration(base, members: Array(nodes.suffix(policy.extra.count)))
        return RoutingPlan(token: expected, snapshot: snapshot, config: data, choices: choices)
    }

    func prepareDelivery(expected: UUID, owner: UUID, startGeneration: UUID? = nil, vpn: Bool = false,
                         plan: RoutingPlan? = nil,
                         keys: any DeliveryKeys = SharedDeliveryKeys.shared) throws -> ConfigDelivery.Pending {
        guard let catalog = try head(), catalog.token == expected else { throw ProfileError.stale }
        let item = try catalog.entry(catalog.active).head.current
        let saved = try open(item)
        let node = try checked(saved)
        // Formal preflight and startup consume the same compiled policy. M1's
        // selected-node experiment must retain its fixed test-only destination.
        let config: Data
        let policy = saved.policy ?? RoutePolicy()
        if let plan {
            guard plan.token == expected, plan.snapshot == item.id, vpn || startGeneration == nil else { throw ProfileError.stale }
            config = plan.config
        } else if vpn || startGeneration == nil {
            // Offline checks can load representative members without probing.
            guard !vpn || policy.required.isEmpty else { throw VPNFailure.selection }
            let nodes = try policy.required.map { try NodeCompilation.compile(saved.source, selected: $0.members[0]) }
            config = try policy.configuration(policy.primary == nil ? node : nodes[0], members: Array(nodes.suffix(policy.extra.count)))
        } else {
            config = Data(node.config.utf8)
        }
        guard try head() == catalog else { throw ProfileError.stale }
        let payload = ConfigDelivery.Payload(profile: catalog.active, snapshot: item.id, revision: item.revision,
                                             config: config, ticket: nil, generation: startGeneration, choices: plan?.choices,
                                             resolver: vpn || startGeneration == nil ? policy.resolver : nil)
        let request = try ConfigDelivery.prepare(payload, owner: owner,
                                                 purpose: vpn ? .vpn : startGeneration == nil ? .validate : .selected, keys: keys)
        pending = (request.id, keys)
        return request
    }

    private func activate(_ id: UUID, in old: Catalog) throws -> ProfileSummary {
        let item = try old.entry(id).head
        let snapshot: Snapshot
        let node: NodeCompilation
        do {
            snapshot = try open(item.current)
            node = try checked(snapshot)
        } catch ProfileError.damaged {
            guard let previous = item.previous else { throw ProfileError.damaged }
            let saved = try open(previous)
            return try commit(saved, node: checked(saved), old: old, target: id, recovery: true)
        }
        var next = old
        if old.active != id {
            next.token = UUID()
            next.active = id
            try publish(next, replacing: old)
        } else { cleanup(keeping: old) }
        return try summary(next, snapshot, node)
    }

    // No suspension between reading the directory and confirming its update.
    func perform(_ action: Action, expected: UUID? = nil) throws -> ProfileSummary? {
        let old = try head()
        if case .restore = action {
            guard let old else { return nil }
            return try activate(old.active, in: old)
        }
        guard old?.token == expected else { throw ProfileError.stale }
        if case .applySubscription(let id, let selection, let approved) = action {
            guard let draft = candidate, draft.id == id, draft.token == expected else { throw ProfileError.stale }
            guard draft.subscription.original == nil || approved else { throw NodeError.unsupported }
            defer { candidate = nil }
            let node = try NodeCompilation.compile(draft.source, selected: selection)
            try load(node)
            let snapshot = Snapshot(source: draft.source, selected: selection, configuration: node.config,
                                    subscription: draft.subscription)
            return try commit(snapshot, node: node, old: old, target: draft.target, update: draft.refresh)
        }
        if case .save(let input, let selection) = action {
            let data = try input.read()
            let node = try NodeCompilation.compile(data, selected: selection)
            try load(node)
            return try commit(Snapshot(source: data, selected: selection, configuration: node.config),
                              node: node, old: old, target: nil)
        }
        guard let old, let position = old.entries.firstIndex(where: { $0.id == old.active })
        else { throw ProfileError.stale }
        let current = old.entries[position].head
        var next = old
        next.token = UUID()
        switch action {
        case .favorite(let index, let flag): return try setFavorite(flag, index: index, expected: old.token)
        case .schedule(let interval): return try setRefresh(interval, expected: old.token)
        case .activate(let id): return try activate(id, in: old)
        case .rename(let text, let target):
            let destination = target ?? old.active
            guard let row = old.entries.firstIndex(where: { $0.id == destination }) else { throw ProfileError.stale }
            let name = text.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty, name.utf8.count <= 64, !name.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
                  !old.entries.contains(where: { $0.id != destination && $0.name.caseInsensitiveCompare(name) == .orderedSame })
            else { throw ProfileError.invalidName }
            next.entries[row].name = name
        case .removeInactiveSubscription(let id):
            guard id != old.active, let row = old.entries.firstIndex(where: { $0.id == id }),
                  try open(old.entries[row].head.current).subscription != nil else { throw ProfileError.stale }
            next.entries.remove(at: row)
        case .clear:
            next.entries.remove(at: position)
            guard let first = next.entries.first else {
                try publish(nil, replacing: old)
                return nil
            }
            // Deleting a damaged profile must still work when another
            // profile is damaged too. Publish only the requested deletion.
            next.active = first.id
            try publish(next, replacing: old)
            return try activate(first.id, in: next)
        case .policy(let policy):
            var saved = try open(current.current)
            let node = try checked(saved)
            let damaged = try metadata(current.current).damaged == true
            if !damaged && policy == (saved.policy ?? RoutePolicy()) { return try summary(old, saved, node) }
            saved.policy = policy
            return try commit(saved, node: node, old: old, target: old.active, explicitPolicy: true)
        case .select(let selected):
            let saved = try open(current.current)
            let node = try NodeCompilation.compile(saved.source, selected: selected)
            try load(node)
            return try commit(Snapshot(source: saved.source, selected: selected, configuration: node.config,
                                       subscription: saved.subscription), node: node, old: old, target: old.active)
        case .rollback:
            guard let previous = current.previous else { throw ProfileError.stale }
            let saved = try open(previous)
            return try commit(saved, node: checked(saved), old: old, target: old.active, rollback: true)
        case .restore, .save, .applySubscription: throw ProfileError.stale
        }
        let saved = try open(next.entry(next.active).head.current)
        let node = try checked(saved)
        try publish(next, replacing: old)
        return try summary(next, saved, node)
    }
}

enum LocalIntent: Sendable {
    case create, append, edit(Int), remove(Int), copy
    case source(NodeSource, replacing: Bool)
}

struct LocalRequest: Identifiable, Sendable {
    let id = UUID()
    let token: UUID?
    let intent: LocalIntent
}

struct LocalPreview: Identifiable, Sendable {
    let id: UUID
    let names: [String]
    let protocols: [String]
    let selection: Int?
    let added: Int
    let removed: Int
    let removedName: String?
}

extension ProfileStore {
    private func localSource(_ old: Catalog?, allowSubscription: Bool = false) throws -> Snapshot {
        guard let old else { throw ProfileError.stale }
        let saved = try open(old.entry(old.active).head.current)
        guard allowSubscription || saved.subscription == nil else { throw ProfileError.stale }
        return saved
    }

    func editableNode(at index: Int, expected: UUID?) throws -> ManualNode {
        let old = try head()
        guard old?.token == expected else { throw ProfileError.stale }
        let saved = try localSource(old)
        _ = try checked(saved)
        let entries = try NodeCompilation.editableNodes(saved.source)
        guard entries.indices.contains(index) else { throw ProfileError.stale }
        return try ManualNode(redacting: entries[index])
    }

    func reviewLocal(_ request: LocalRequest, form: ManualNode? = nil) throws -> LocalPreview {
        try Task.checkCancellation()
        let old = try head()
        guard old?.token == request.token else { throw ProfileError.stale }
        localDraft = nil
        var target: UUID?
        var policy: RoutePolicy?
        var prior: Snapshot?
        var changed: Int?
        let source: Data
        func encode(_ entries: [[String: Any]]) throws -> Data {
            try JSONSerialization.data(withJSONObject: ["outbounds": entries], options: [.sortedKeys])
        }
        switch request.intent {
        case .create:
            guard let form else { throw NodeError.invalid }
            source = try encode([form.outbound()])
            changed = 0
        case .source(let input, let replacing):
            if replacing { prior = try localSource(old); target = old?.active }
            source = try input.read()
        case .copy:
            let saved = try localSource(old, allowSubscription: true)
            _ = try checked(saved)
            source = saved.source
            policy = saved.policy?.withoutAutomation
            changed = saved.selected
        case .append, .edit, .remove:
            let saved = try localSource(old)
            prior = saved
            target = old?.active
            var entries = try NodeCompilation.editableNodes(saved.source)
            switch request.intent {
            case .append:
                guard let form else { throw NodeError.invalid }
                changed = entries.count
                entries.append(try form.outbound())
            case .edit(let i):
                guard let form, entries.indices.contains(i) else { throw ProfileError.stale }
                entries[i] = try form.outbound(original: entries[i])
                changed = i
            case .remove(let i):
                guard entries.count > 1, entries.indices.contains(i) else { throw ProfileError.stale }
                entries.remove(at: i)
            default: throw ProfileError.stale
            }
            source = try encode(entries)
        }
        if target == nil, (old?.entries.count ?? 0) >= Self.capacity { throw ProfileError.full }
        let node = try NodeCompilation.compile(source, selected: changed ?? 0)
        try load(node)
        let previous = try prior.map { try checked($0) }
        let changes = node.changes(from: previous, selected: prior?.selected ?? 0)
        var selection = changes.selection
        var removedName: String?
        if let prior, let previous {
            if var mapped = prior.policy, prior.source != source, !mapped.groups.isEmpty {
                try mapped.remap(from: previous.identities, to: node.identities)
            }
            switch request.intent {
            case .edit, .append: selection = prior.selected
            case .remove(let i):
                removedName = previous.names[i]
                selection = i == prior.selected ? nil : prior.selected - (i < prior.selected ? 1 : 0)
            default: break
            }
        } else if case .copy = request.intent { selection = changed }
        try Task.checkCancellation()
        let id = UUID()
        localDraft = LocalDraft(id: id, token: request.token, target: target, source: source, policy: policy)
        return LocalPreview(id: id, names: node.names, protocols: node.protocols, selection: selection,
                            added: changes.added, removed: changes.removed, removedName: removedName)
    }

    func discardLocal(_ id: UUID) {
        if localDraft?.id == id { localDraft = nil }
    }

    func applyLocal(_ id: UUID, selected: Int, expected: UUID?) throws -> ProfileSummary {
        let old = try head()
        guard let draft = localDraft, draft.id == id, draft.token == expected, old?.token == expected,
              draft.target == nil || draft.target == old?.active else { throw ProfileError.stale }
        let node = try NodeCompilation.compile(draft.source, selected: selected)
        try load(node)
        try Task.checkCancellation()
        return try commit(Snapshot(source: draft.source, selected: selected, configuration: node.config,
                                   policy: draft.policy), node: node, old: old, target: draft.target)
    }
}
