import Foundation
import os

// Host tests only. Never read or modify the Mac's Keychain.
private final class TestIndex: ProfileIndex {
    enum Fault { case none, locked, write, afterWrite }
    private let state = OSAllocatedUnfairLock(initialState: (data: Data?.none, fault: Fault.none))
    func inject(_ fault: Fault) { state.withLock { $0.fault = fault } }
    func read() throws -> Data? {
        try state.withLock {
            if $0.fault == .locked { throw ProfileError.keychain }
            return $0.data
        }
    }
    func replace(_ data: Data?, existing: Bool) throws {
        try state.withLock {
            guard $0.fault != .write && ($0.data != nil) == existing else { throw ProfileError.keychain }
            $0.data = data
            if $0.fault == .afterWrite { $0.fault = .locked }
        }
    }
}

private final class TestKeys: DeliveryKeys {
    private let state = OSAllocatedUnfairLock(initialState: [UUID: Data]())
    func issue(_ key: Data, for id: UUID) throws { state.withLock { $0 = [id: key] } }
    func consume(_ id: UUID) throws -> Data {
        guard let key = state.withLock({ $0.removeValue(forKey: id) }) else { throw DeliveryError.unavailable }
        return key
    }
    func revoke(_ id: UUID) { _ = state.withLock { $0.removeValue(forKey: id) } }
}

enum ProfileStoreChecks {
    static func probeDelivery(_ ticket: Data, _ config: Data) throws {
        let owner = UUID(), generation = UUID()
        let keys = TestKeys()
        let payload = ConfigDelivery.Payload(profile: owner, snapshot: generation, revision: 1,
                                             config: config, ticket: ticket)
        func prepare() throws -> Data {
            try ConfigDelivery.prepare(payload, owner: owner, purpose: .probe, keys: keys).wire
        }
        let wire = try prepare()
        let (received, bytes) = try ConfigDelivery.probe(wire, owner: owner, generation: generation, keys: keys)
        precondition(received.data == ticket && bytes == config)
        let wrongGeneration = try prepare()
        precondition((try? ConfigDelivery.probe(wrongGeneration, owner: owner, generation: UUID(), keys: keys)) == nil)
        let wrongPurpose = try prepare()
        precondition((try? ConfigDelivery.validate(wrongPurpose, owner: owner, keys: keys)) == nil)
    }

    // Synthetic measurements only. Include compilation, authenticated cache
    // writes and read-back, with no Keychain calls or network connections.
    static func batchMeasurement() async throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = ProfileStore(directory: dir, index: TestIndex())
        let input = (0..<64).map { "ss://aes-128-gcm:test@host\($0).test:443#Node\($0)" }.joined(separator: "\n")
        let saved = try await store.perform(.save(.text(Data(input.utf8)), 0))!
        for round in 0..<6 {
            let start = ContinuousClock.now
            let result = try await store.latencies(indices: Array(0..<64), expected: saved.id, measure: { _ in 23 })
            let duration = start.duration(to: .now).components
            let fresh = try await store.currentSummary(expected: saved.id)
            precondition(result.count == 64 && fresh.history.count == 64 && fresh.history.values.allSatisfy { $0.count == round + 1 })
            print("batch", round, Int(duration.seconds) * 1000 + Int(duration.attoseconds / 1_000_000_000_000_000))
        }
    }

    private static func mixedSubscriptionChecks(_ dir: URL, _ index: TestIndex) async throws {
        let store = ProfileStore(directory: dir, index: index)
        let url = "https://mixed.test/list"
        let yaml = """
        proxies:
          - {name: Two, type: vmess, server: two.test, port: 443, uuid: '727ff9c2-60fc-41be-ab31-d8cb08595425', alterId: 0, cipher: auto, tls: true, network: ws, ws-opts: {path: /ws}}
          - {name: Three, type: hysteria2, server: three.test, port: 443, password: synthetic, sni: three.test}
          - {name: Unsupported, type: tuic}
          - {name: Unsafe, type: trojan, server: unsafe.test, port: 443, password: synthetic, skip-cert-verify: true}
        rules: [MATCH,DIRECT]
        """
        let bytes = Data(yaml.utf8)
        let draft = try await store.previewSubscription(address: url, expected: nil) { _ in bytes }
        precondition(draft.needsConsent && draft.clash && draft.names == ["Two", "Three"])
        precondition(draft.skipped == 2 && draft.options == 1 && draft.other == 1)
        let extraction = try NodeCompilation.extract(bytes)
        for i in draft.names.indices {
            try NodeCompilation.compile(Data(extraction.source.utf8), selected: i).load()
        }
        do {
            _ = try await store.perform(.applySubscription(draft.id, 0))
            fatalError("mixed subscription saved without review")
        } catch NodeError.unsupported {}
        let saved = try await store.perform(.applySubscription(draft.id, 0, approveExtraction: true))!
        _ = try await store.setRefresh(.hourly, expected: saved.id)
        let review = try await store.refreshIfDue(expected: saved.id, now: Date().addingTimeInterval(7200)) { _ in
            SubscriptionDownload(data: Data(yaml.replacingOccurrences(of: "tuic", with: "anytls").utf8))
        }!
        precondition(review.id == saved.id && review.revision == saved.revision && review.refresh.outcome == .review)
        let json = #"{"outbounds":[{"type":"shadowsocks","tag":"One","server":"one.test","server_port":443,"method":"aes-128-gcm","password":"synthetic"}],"dns":{}}"#
        let partial = try await store.previewSubscription(address: nil, expected: saved.id) { _ in Data(json.utf8) }
        precondition(partial.needsConsent && partial.singbox && partial.skipped == 0)
        do {
            _ = try await store.perform(.applySubscription(partial.id, 0), expected: saved.id)
            fatalError("runtime omitted without review")
        } catch NodeError.unsupported {}
        await store.discardPreview(partial.id)
        do {
            _ = try NodeCompilation.extract(Data("tuic://dummy".utf8))
            fatalError("unsupported protocol")
        } catch SubscriptionError.protocols {}
        do {
            _ = try NodeCompilation.extract(Data("trojan://synthetic@two.test:443?allowInsecure=1".utf8))
            fatalError("unsupported options")
        } catch SubscriptionError.options {}
        do {
            _ = try NodeCompilation.extract(Data("proxy-providers: {}".utf8))
            fatalError("missing standalone nodes")
        } catch SubscriptionError.empty {}
        _ = try await store.perform(.clear, expected: saved.id)
    }

    private static func reviewRegressions(_ dir: URL, _ index: TestIndex, _ input: Data) async throws {
        let store = ProfileStore(directory: dir, index: index)
        let original = try await store.perform(.save(.text(input), 0))!
        let rules = try MobileRuleSet.parse("DOMAIN,blocked.test", action: .block, group: nil)
        let set = MobileRuleSet(name: "Guard", address: "https://example.test/list", interval: .daily,
                                appendBlocks: true, rules: rules)
        let group = RouteGroup(name: "Auto", members: [0,1])
        let policy = RoutePolicy(mode: .rule, groups: [group], defaultGroup: group.id, sets: [set], monitor: true)
        let saved = try await store.perform(.policy(policy), expected: original.id)!
        let sidecar = dir.appending(path: saved.snapshotID.uuidString + ".nrm")
        try FileManager.default.removeItem(at: sidecar)
        let missing = try await store.perform(.restore)!
        precondition(missing.metadataDamaged && missing.nextJob == nil && missing.policy.monitor == nil)
        try Data([0]).write(to: sidecar)
        let starred = try await store.setFavorite(true, index: 1, expected: saved.id)
        precondition(starred.favorites == [1] && starred.metadataDamaged && starred.nextJob == nil)
        _ = try await store.latency(index: 1, expected: saved.id) { _ in 28 }
        let cold = ProfileStore(directory: dir, index: index)
        let after = try await cold.perform(.restore)!
        precondition(after.metadataDamaged && after.nextJob == nil && after.policy == policy.withoutAutomation)
        _ = try await cold.refreshRuleIfDue(expected: after.id) { _ in fatalError("lost metadata restarted network") }
        let reset = try await cold.perform(.policy(after.policy), expected: after.id)!
        precondition(!reset.metadataDamaged && reset.nextJob == nil && reset.policy.monitor == nil)
        let rearmed = try await store.perform(.policy(policy), expected: reset.id)!
        let pending = OSAllocatedUnfairLock(initialState: UUID?.none)
        do {
            _ = try await store.refreshRuleIfDue(expected: rearmed.id) { _ in
                let draft = try await store.reviewLocal(LocalRequest(token: rearmed.id, intent: .copy))
                pending.withLock { $0 = draft.id }
                return SubscriptionDownload(data: Data("DOMAIN,blocked.test\nDOMAIN,next.test".utf8))
            }
            fatalError("late update superseded pending edit")
        } catch ProfileError.stale {}
        await store.discardLocal(pending.withLock { $0! })
        let stopped = Task {
            try await store.latencies(indices: [0,1], expected: rearmed.id, measure: { _ in 44 }) { event in
                if case .finished = event {
                    _ = try? await store.setFavorite(true, index: 0, expected: rearmed.id)
                    withUnsafeCurrentTask { $0?.cancel() }
                }
            }
        }
        do { _ = try await stopped.value; fatalError("ignored cancellation") }
        catch is CancellationError {}
        let current = try await cold.currentSummary(expected: rearmed.id)
        precondition(current.favorites == [0,1] && current.latency.values.filter { $0.milliseconds == 44 }.count == 1)
        _ = try await cold.perform(.clear, expected: rearmed.id)
        print("Lost sidecar, safe recovery, late rule downloads, partial cancellation and concurrent favorite passed")
    }

    static func run() async throws {
        let hello = DeliveryHello()
        let answer = DeliveryHello.reply(to: hello.request)!
        precondition(hello.accepts(answer) && !DeliveryHello().accepts(answer))
        precondition(!hello.accepts(hello.request) && DeliveryHello.reply(to: answer) == nil)
        precondition(DeliveryHello.reply(to: hello.request.dropLast()) == nil)
        precondition(DeliveryHello.reply(to: hello.request + Data([0])) == nil)
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appending(path: UUID().uuidString, directoryHint: .isDirectory)
        defer { try? fm.removeItem(at: dir) }
        let index = TestIndex()
        let store = ProfileStore(directory: dir, index: index)
        let input = Data("ss://aes-128-gcm:synthetic-pass@first.test:443#One\nss://aes-256-gcm:demo@second.test:443#Two".utf8)
        try await mixedSubscriptionChecks(dir, index)
        print("Mixed Clash and sing-box previews, explicit consent, automatic review and VMess/Hysteria2 loads passed")
        try await reviewRegressions(dir, index, input)
        try await advancedProfiles(dir, index, input)
        try await localNodes(dir, index, input)
        try await policyChecks(dir, index, input)
        try await groupChecks(dir, index, input)
        try await stabilityChecks(dir, index, input)
        try await management(dir, index)
        try await product(dir, index)
        try await subscriptions(dir, index)
        let first = try await store.perform(.save(.text(input), 0))!
        let second = try await store.perform(.select(1), expected: first.id)!
        precondition(second.revision == 2 && second.previous == 1 && second.selected == 1)
        func files() throws -> [URL] {
            try fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil).filter { $0.pathExtension == "nrs" }
        }
        let pair = try files()
        precondition(pair.count == 2)
        for data in try pair.map({ try Data(contentsOf: $0) }) + [index.read()!] {
            for marker in ["synthetic-pass", "first.test", "second.test", "aes-128-gcm", input.base64EncodedString()] {
                precondition(data.range(of: Data(marker.utf8)) == nil)
            }
        }
        // Reconstruct the previous JSON-only index to exercise a real migration.
        let plist = try PropertyListSerialization.propertyList(from: index.read()!, format: nil) as! [String: Any]
        let entries = plist["entries"] as! [[String: Any]]
        var legacy = entries[0]["head"] as! [String: Any]
        for key in ["previous", "current"] {
            var ref = legacy[key] as! [String: Any]
            ref["key"] = (ref["key"] as! Data).base64EncodedString()
            legacy[key] = ref
        }
        try index.replace(JSONSerialization.data(withJSONObject: legacy), existing: true)
        let migrated = try await store.perform(.restore)!
        precondition(migrated.id == second.id && migrated.previous == 1)
        let before = try index.read()
        do {
            _ = try await store.perform(.clear, expected: first.id)
            fatalError("stale clear")
        } catch ProfileError.stale {}
        do {
            _ = try await store.perform(.save(.text(Data("invalid".utf8)), 0), expected: second.id)
            fatalError("invalid source")
        } catch NodeError.invalid {}
        let rejecting = ProfileStore(directory: dir, index: index) { _ in throw NodeError.kernel }
        do {
            _ = try await rejecting.perform(.select(0), expected: second.id)
            fatalError("bad candidate")
        } catch NodeError.kernel {}
        for fault: TestIndex.Fault in [.locked, .write] {
            index.inject(fault)
            do {
                _ = try await store.perform(.rollback, expected: second.id)
                fatalError("index failure ignored")
            } catch ProfileError.keychain {}
        }
        index.inject(.none)
        let retained = try index.read()
        precondition(before == retained)
        let cold = ProfileStore(directory: dir, index: index)
        let restored = try await cold.perform(.restore)!
        precondition(restored.id == second.id && restored.selected == 1)
        let manual = try await cold.perform(.rollback, expected: second.id)!
        precondition(manual.revision == 3 && manual.selected == 0 && manual.previous == 2)
        let active = dir.appending(path: manual.id.uuidString + ".nrs")
        let previous = dir.appending(path: second.id.uuidString + ".nrs")
        try Data(contentsOf: previous).write(to: active)
        let recovered = try await store.perform(.restore)!
        precondition(recovered.recovered && recovered.revision == 4 && recovered.previous == nil && recovered.selected == 1)
        index.inject(.afterWrite)
        do {
            _ = try await store.perform(.select(0), expected: recovered.id)
            fatalError("unconfirmed commit")
        } catch ProfileError.unconfirmed {}
        index.inject(.none)
        let committed = try await cold.perform(.restore)!
        precondition(committed.revision == 5 && committed.selected == 0)
        let selective = ProfileStore(directory: dir, index: index) { node in
            if node.method == "aes-128-gcm" { throw NodeError.kernel }
            try node.load()
        }
        let fallback = try await selective.perform(.restore)!
        precondition(fallback.recovered && fallback.selected == 1 && fallback.revision == 6)
        let id = fallback.id
        let successes = await withTaskGroup(of: Bool.self) { group in
            for _ in 0..<5 {
                group.addTask { (try? await store.perform(.select(0), expected: id)) != nil }
            }
            var n = 0
            for await success in group where success { n += 1 }
            return n
        }
        precondition(successes == 1)
        let last = try await store.perform(.restore)!
        let finalPair = try files()
        precondition(finalPair.count == 2 && last.revision == 7)
        for file in finalPair { try Data([1, 2]).write(to: file) }
        let saved = try index.read()
        do {
            _ = try await store.perform(.restore)
            fatalError("both damaged")
        } catch ProfileError.damaged {}
        let unchanged = try index.read()
        precondition(saved == unchanged)
        _ = try await store.perform(.clear, expected: last.id)
        let empty = try await cold.perform(.restore)
        let remaining = try files()
        precondition(empty == nil && remaining.isEmpty)
        try await multiple(store, input)
        for path in try files() {
            try Data([1]).write(to: path)
        }
        for count in (1...ProfileStore.capacity).reversed() {
            let current = try await store.profileDirectory()!
            precondition(current.choices.count == count)
            do {
                _ = try await store.perform(.clear, expected: current.token)
                precondition(count == 1)
            } catch ProfileError.damaged { precondition(count > 1) }
        }
        let finalDirectory = try await store.profileDirectory()
        precondition(finalDirectory == nil)
        print("Encrypted versions: cold restore, rollback, faults, concurrent edits and clear passed")
    }

    private static func policyChecks(_ dir: URL, _ index: TestIndex, _ input: Data) async throws {
        let api = ProfileStore(directory: dir, index: index)
        let draft = try await api.reviewSubscription(address: "https://fixture.test/list", expected: nil) { _ in
            SubscriptionDownload(data: input)
        }
        let base = try await api.perform(.applySubscription(draft.id, 0))!
        precondition(base.policy == RoutePolicy())
        let policy = RoutePolicy(mode: .rule, dns: .quad9, rules: [
            MobileRule(value: "private.example.test", port: 443, network: .tcp),
            MobileRule(kind: .cidr, value: "192.0.2.0/24", action: .direct)
        ])
        let result = try policy.predict(LabQuery(target: "sub.private.example.test", port: 443, network: .tcp))
        precondition(result.action == "block" && result.index == 0 && result.needsSniff)
        let ip = try policy.predict(LabQuery(target: "192.0.2.43", port: 53, network: .udp))
        precondition(ip.action == "proxy" && ip.dnsGuard && ip.literal)
        let edited = try await api.perform(.policy(policy), expected: base.id)!
        precondition(edited.revision == 2 && edited.policy == policy && edited.snapshotID != base.snapshotID)
        let stable = try await api.perform(.policy(policy), expected: edited.id)!
        precondition(stable.id == edited.id)
        var invalid = policy
        invalid.rules[0].action = .direct
        do {
            _ = try await api.perform(.policy(invalid), expected: edited.id)
            fatalError("domain direct bypass")
        } catch NodeError.invalid {}
        do {
            _ = try await api.perform(.policy(RoutePolicy()), expected: base.id)
            fatalError("stale policy update")
        } catch ProfileError.stale {}
        let cold = ProfileStore(directory: dir, index: index)
        let restored = try await cold.perform(.restore)!
        precondition(restored.policy == policy && restored.id == edited.id)
        let owner = UUID(), generation = UUID(), keys = TestKeys()
        let pending = try await cold.prepareDelivery(expected: restored.id, owner: owner, startGeneration: generation,
                                                     vpn: true, keys: keys)
        let payload = try ConfigDelivery.vpn(pending.wire, owner: owner, generation: generation, keys: keys)
        let doc = try JSONSerialization.jsonObject(with: payload.config) as! [String: Any]
        let compiled = doc["nr_policy"] as! [String: Any]
        precondition(compiled["dns"] as? String == "quad9" && (compiled["rules"] as? [Any])?.count == 2)
        for url in try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) {
            let data = try Data(contentsOf: url)
            precondition(data.range(of: Data("private.example.test".utf8)) == nil)
        }
        let back = try await cold.perform(.rollback, expected: restored.id)!
        precondition(back.policy == RoutePolicy())
        let redo = try await cold.perform(.rollback, expected: back.id)!
        let selected = try await cold.perform(.select(1), expected: redo.id)!
        let change = try await cold.reviewSubscription(address: nil, expected: selected.id) { _ in
            SubscriptionDownload(data: input + Data("\nss://aes-128-gcm:demo@third.test:443#Three".utf8))
        }
        let updated = try await cold.perform(.applySubscription(change.id, 1), expected: selected.id)!
        precondition(updated.policy == policy && updated.selected == 1)
        _ = try await cold.perform(.clear, expected: updated.id)
        print("Policy offline load, trace, encrypted delivery, snapshot rollback and refresh isolation passed")
    }

    private static func stabilityChecks(_ dir: URL, _ index: TestIndex, _ input: Data) async throws {
        let group = RouteGroup(name: "stable", members: [0, 1])
        for (old, new, winner) in [(100, 71, 0), (100, 70, 1), (200, 161, 0), (200, 160, 1), (0, 90, 1)] {
            let choice = try group.resolve([0: old, 1: new], incumbent: 0)
            precondition(choice == winner)
        }
        let diff = RuleDiff(old: "a\nb\na", new: "b\na\nc")
        precondition(diff.removed == ["a"] && diff.added == ["c"] && diff.reordered && !diff.onlyAppended)
        let api = ProfileStore(directory: dir, index: index)
        let draft = try await api.reviewSubscription(address: "https://sub.test/list?seed=hidden", expected: nil) { _ in
            SubscriptionDownload(data: input)
        }
        let original = try await api.perform(.applySubscription(draft.id, 0))!
        let originalRows = try MobileRuleSet.parse("DOMAIN,old.example.test", action: .block, group: nil)
        let set = MobileRuleSet(name: "sample", address: "https://sub.test/rules", interval: .hourly,
                                appendBlocks: true, rules: originalRows)
        let policy = RoutePolicy(mode: .rule, groups: [group], defaultGroup: group.id, sets: [set])
        let base = try await api.perform(.policy(policy), expected: original.id)!
        _ = try await api.setFavorite(true, index: 1, expected: base.id)
        let now = Date()
        let options = URLSessionConfiguration.ephemeral
        options.protocolClasses = [SubscriptionStub.self]
        let added = try await api.refreshRuleIfDue(expected: base.id, now: now) { url in
            try await SubscriptionClient.download(url, configuration: options)
        }!
        precondition(added.id != base.id && added.policy.effective.count == 2 && added.ruleChecks[set.id]?.outcome == .updated)
        let early = try await api.refreshRuleIfDue(expected: added.id, now: now.addingTimeInterval(3599)) { _ in
            fatalError("early rule request")
        }
        precondition(early == nil)
        let review = try await api.refreshRuleIfDue(expected: added.id, now: now.addingTimeInterval(3601)) { _ in
            SubscriptionDownload(data: Data("DOMAIN,other.test".utf8))
        }!
        precondition(review.id == added.id && review.policy == added.policy && review.ruleChecks[set.id]?.pending == "DOMAIN,other.test")
        let cold = ProfileStore(directory: dir, index: index)
        let restored = try await cold.perform(.restore)!
        precondition(restored.ruleChecks == review.ruleChecks)
        let failed = try await cold.refreshRuleIfDue(expected: review.id, now: now.addingTimeInterval(7202)) { _ in
            SubscriptionDownload(data: Data("MATCH,DIRECT".utf8))
        }!
        precondition(failed.ruleChecks[set.id]?.outcome == .failed && failed.ruleChecks[set.id]?.pending != nil)
        precondition(failed.nextRule?.date == now.addingTimeInterval(8102))
        let pass = "Synthetic backup passphrase"
        let blob = try await cold.exportBackup(expected: failed.id, password: pass)
        let second = try await cold.exportBackup(expected: failed.id, password: pass)
        precondition(blob != second)
        for value in ["sub.test", "first.test", "old.example.test", pass, "synthetic-pass"] {
            precondition(blob.range(of: Data(value.utf8)) == nil)
        }
        var altered = blob
        altered[altered.count - 1] ^= 1
        for (data, secret) in [(blob, pass + "x"), (altered, pass), (Data(blob.prefix(10)), pass)] {
            do {
                _ = try await cold.reviewBackup(.text(data), password: secret, expected: failed.id)
                fatalError("invalid backup accepted")
            } catch {}
        }
        let file = dir.appending(path: "roundtrip.nrb")
        try blob.write(to: file)
        let preview = try await cold.reviewBackup(.file(file), password: pass, expected: failed.id)
        try FileManager.default.removeItem(at: file)
        precondition(preview.subscription && preview.groups == 1 && preview.rules == 2 && preview.nodes == 2)
        let next = try await cold.importBackup(preview.id, expected: failed.id)
        precondition(next.directory.choices.count == 2 && next.directory.active != failed.directory.active)
        precondition(next.policy.sets[0].interval == nil && next.nextJob == nil && next.favorites == [1])
        precondition(next.history.isEmpty && next.ruleChecks.isEmpty && next.policy.groups == policy.groups)
        do {
            _ = try await cold.importBackup(preview.id, expected: next.id)
            fatalError("backup replay")
        } catch ProfileError.stale {}
        let plan = try await cold.resolveRoutes(expected: next.id, snapshot: next.snapshotID, switching: true, incumbents: [0]) {
            $0.config.contains("first.test") ? 100 : 80
        }
        precondition(plan.choices == [0])
        let prior = try await cold.perform(.clear, expected: next.id)!
        do {
            _ = try await cold.refreshRuleIfDue(expected: prior.id, now: now.addingTimeInterval(8500)) { _ in
                _ = try await cold.perform(.rollback, expected: prior.id)
                return SubscriptionDownload(data: Data("DOMAIN,late.test".utf8))
            }
            fatalError("late refresh committed")
        } catch ProfileError.stale {}
        let back = try await cold.perform(.restore)!
        precondition(back.policy.effective.count == 1 && back.nextJob == nil && back.ruleChecks.isEmpty)
        _ = try await cold.perform(.clear, expected: back.id)
        print("Schedule, append/review, backoff, stale downloads, protected reconnect and encrypted backup round trip passed")
    }

    @MainActor
    private static func advancedProfiles(_ dir: URL, _ index: TestIndex, _ input: Data) async throws {
        let store = ProfileStore(directory: dir, index: index)
        let saved = try await store.perform(.save(.text(input), 0))!
        let password = "offline test password"
        let file = try await store.exportBackup(expected: saved.id, password: password, desktop: true)
        precondition((try? ProfileBackup.desktopItems(file, password: password + "x")) == nil)
        let rows = try await store.reviewDesktop(.text(file), expected: saved.id, password: password)
        let preview = try await store.desktopProfile(rows.id, row: 0, expected: saved.id)
        precondition(preview.nodes == 2 && !preview.subscription && !preview.direct)
        index.inject(.write)
        do {
            _ = try await store.importBackup(preview.id, expected: saved.id)
            fatalError("backup published with failed Keychain replace")
        } catch ProfileError.keychain {}
        index.inject(.none)
        let copied = try await store.importBackup(preview.id, expected: saved.id)
        precondition(copied.names == saved.names)
        let back = try await store.perform(.clear, expected: copied.id)!
        let group = RouteGroup(name: "test", strategy: .quality, members: [0,1])
        let preferred = try group.resolve([0: 12, 1: 80], scores: [0: 30, 1: 87])
        let held = try group.resolve([0: 12, 1: 80], incumbent: 0, scores: [0: 80, 1: 87])
        let excluded = try group.resolve([0: 12, 1: 0], scores: [0: 10, 1: 100])
        precondition(preferred == 1 && held == 0 && excluded == 0)
        let now = Date()
        let quality = NodeQuality([30, 31, 30].map { LatencySample(milliseconds: $0, date: now) }, at: now)
        let weaker = NodeQuality([30, 0, 350].map { LatencySample(milliseconds: $0, date: now) }, at: now)
        precondition(quality.score! > weaker.score! && NodeQuality([], at: now).score == nil)
        var policy = RoutePolicy(dns: .doh, groups: [group], defaultGroup: group.id,
            resolver: ResolverEndpoint(addresses: "192.0.2.1, 2001:db8::1", endpoint: "https://resolver.test/dns-query"), monitor: true)
        let test = try NodeCompilation.compile(input)
        try policy.check(test, source: input)
        precondition((try? policy.dns.validate(policy.resolver, direct: true)) == nil)
        precondition(!ResolverEndpoint(addresses: "127.0.0.1", endpoint: "").valid(for: .custom))
        precondition(!ResolverEndpoint(addresses: "192.0.2.1", endpoint: "https://r.test/?secret").valid(for: .doh))
        policy.dns = .dot
        policy.resolver?.endpoint = "resolver.test"
        try policy.check(test, source: input)
        let active = try await store.perform(.policy(policy), expected: back.id)!
        let backend = SimulatedVPN()
        backend.health = TunnelHealth()
        backend.choices = [0]
        let vpn = VPNController(backend: backend)
        await vpn.refresh()
        await vpn.connect(token: active.id, snapshot: active.snapshotID)
        try await vpn.observeExit(url: URL(string:"https://example.test/exit")!, expected: "192.0.2.8", snapshot: active.snapshotID) { _ in
            Data("192.0.2.7\n".utf8)
        }
        precondition(vpn.exitResult?.matches == false)
        let report = try vpn.diagnosticJSON(policy: policy, snapshot: active.snapshotID)
        for value in ["192.0.2.", "resolver.test", "example.test"] { precondition(!String(decoding: report, as: UTF8.self).contains(value)) }
        backend.health?.revision = 1
        await vpn.refresh()
        precondition(vpn.exitResult == nil)
        do {
            try await vpn.observeExit(url: URL(string: "https://example.test/exit")!, expected: "", snapshot: active.snapshotID) { _ in
                await vpn.clearExitObservation()
                return Data("192.0.2.8".utf8)
            }
            fatalError("late exit observation survived a field edit")
        } catch VPNFailure.changed {}
        precondition(vpn.exitResult == nil)
        let measure: ProfileStore.Measure = { $0.config.contains("first.test") ? 0 : 40 }
        backend.prepared = try await store.resolveRoutes(expected: active.id, snapshot: active.snapshotID, switching: true, incumbents: [0], measure: measure)
        await vpn.monitor(active, store: store, measure: measure)
        precondition(vpn.monitorState == .confirming && backend.stops == 0)
        await vpn.monitor(active, store: store, measure: measure)
        precondition(backend.stops == 1 && backend.starts == 2 && vpn.metrics?.choices == [1])
        await vpn.disconnect()
        _ = try await store.perform(.clear, expected: active.id)
        for kind in [ManualNode.Kind.vmess, .hysteria2] {
            var form = ManualNode()
            form.kind = kind
            form.name = "Demo"
            form.host = "node.test"
            form.secret = kind == .vmess ? "727ff9c2-60fc-41be-ab31-d8cb08595425" : "synthetic"
            let draft = try await store.reviewLocal(LocalRequest(token: nil, intent: .create), form: form)
            await store.discardLocal(draft.id)
        }
        print("Encrypted desktop exchange, quality, protected failover, exit expiry, DoH/DoT, VMess and Hysteria2 load passed")
    }

    private static func localNodes(_ dir: URL, _ index: TestIndex, _ input: Data) async throws {
        let store = ProfileStore(directory: dir, index: index)
        var form = ManualNode()
        form.name = "Example"
        form.host = "node.test"
        for method in ManualNode.methods {
            form.method = method
            form.secret = method.hasPrefix("2022-")
                ? Data(repeating: 7, count: method.contains("128") ? 16 : 32).base64EncodedString()
                : "local-synthetic-secret"
            let preview = try await store.reviewLocal(LocalRequest(token: nil, intent: .create), form: form)
            precondition(preview.names == ["Example"] && preview.selection == 0)
            await store.discardLocal(preview.id)
        }
        form.kind = .vless
        form.secret = "727ff9c2-60fc-41be-ab31-d8cb08595425"
        form.transport = .reality
        form.sni = "edge.test"
        form.publicKey = Data(repeating: 7, count: 32).base64EncodedString().replacingOccurrences(of: "=", with: "")
        form.shortID = "ab12"
        form.vision = true
        let draft = try await store.reviewLocal(LocalRequest(token: nil, intent: .create), form: form)
        let initial = try await store.applyLocal(draft.id, selected: 0, expected: nil)
        var edit = try await store.editableNode(at: 0, expected: initial.id)
        precondition(edit.secret.isEmpty && edit.vision && edit.transport == .reality && edit.shortID == "ab12")
        edit.host = "changed.test"
        let invalid = try? await store.reviewLocal(LocalRequest(token: initial.id, intent: .edit(0)), form: edit)
        precondition(invalid == nil)
        edit.host = form.host
        edit.name = "Renamed"
        _ = try await store.setFavorite(true, index: 0, expected: initial.id)
        let revised = try await store.reviewLocal(LocalRequest(token: initial.id, intent: .edit(0)), form: edit)
        precondition(revised.added == 0 && revised.removed == 0)
        let renamed = try await store.applyLocal(revised.id, selected: 0, expected: initial.id)
        precondition(renamed.favorites == [0] && renamed.names == ["Renamed"])
        form.kind = .trojan
        form.name = "Second"
        form.vision = false
        form.transport = .websocket
        form.wsHost = "edge.test"
        form.path = "/socket"
        form.secret = "local-synthetic-secret"
        let append = LocalRequest(token: renamed.id, intent: .append)
        let previous = try await store.reviewLocal(append, form: form)
        let add = try await store.reviewLocal(append, form: form)
        await store.discardLocal(previous.id)
        let stale = try? await store.applyLocal(previous.id, selected: 0, expected: renamed.id)
        precondition(stale == nil && add.selection == 0 && add.added == 1)
        let pair = try await store.applyLocal(add.id, selected: 1, expected: renamed.id)
        let ws = try await store.editableNode(at: 1, expected: pair.id)
        precondition(ws.secret.isEmpty && ws.wsHost == "edge.test" && ws.path == "/socket")
        let request = LocalRequest(token: pair.id, intent: .remove(1))
        let remove = try await store.reviewLocal(request)
        precondition(remove.selection == nil && remove.removedName == "Second")
        let bad = try? await store.applyLocal(remove.id, selected: 5, expected: pair.id)
        precondition(bad == nil)
        let single = try await store.applyLocal(remove.id, selected: 0, expected: pair.id)
        precondition(single.favorites == [0] && single.names == ["Renamed"])
        let last = try? await store.reviewLocal(LocalRequest(token: single.id, intent: .remove(0)))
        precondition(last == nil)
        let back = try await store.perform(.rollback, expected: single.id)!
        precondition(back.selected == 1 && back.names == pair.names)
        let source = LocalRequest(token: back.id, intent: .source(.text(input), replacing: true))
        let replace = try await store.reviewLocal(source)
        precondition(replace.selection == nil && replace.removed == 2 && replace.added == 2)
        let other = try await store.perform(.rename("Other"), expected: back.id)!
        let conflict = try? await store.applyLocal(replace.id, selected: 0, expected: back.id)
        precondition(conflict == nil)
        for url in try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) {
            let bytes = try Data(contentsOf: url)
            precondition(bytes.range(of: Data(form.secret.utf8)) == nil)
        }
        _ = try await store.perform(.clear, expected: other.id)
        let file = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        try input.write(to: file)
        let fileRequest = LocalRequest(token: nil, intent: .source(.file(file), replacing: false))
        let fileDraft = try await store.reviewLocal(fileRequest)
        try Data("ss://invalid".utf8).write(to: file)
        let captured = try await store.applyLocal(fileDraft.id, selected: 1, expected: nil)
        precondition(captured.names == ["One", "Two"] && captured.selected == 1)
        let updateFile = LocalRequest(token: captured.id, intent: .source(.file(file), replacing: true))
        let malformed = try? await store.reviewLocal(updateFile)
        precondition(malformed == nil)
        try Data(repeating: 0, count: NodeCompilation.limit + 1).write(to: file)
        let oversized = try? await store.reviewLocal(updateFile)
        precondition(oversized == nil)
        let second = Data(input.split(separator: 10)[1])
        try (second + Data([10]) + second).write(to: file)
        let duplicate = try await store.reviewLocal(updateFile)
        precondition(duplicate.selection == nil)
        await store.discardLocal(duplicate.id)
        let discarded = try? await store.applyLocal(duplicate.id, selected: 0, expected: captured.id)
        precondition(discarded == nil)
        let unchanged = try await store.perform(.restore)!
        precondition(unchanged.id == captured.id && unchanged.selected == 1)
        _ = try await store.perform(.clear, expected: unchanged.id)
        let sub = try await store.previewSubscription(address: "https://sub.test/list", expected: nil) { _ in input }
        let saved = try await store.perform(.applySubscription(sub.id, 1))!
        let denied = try? await store.reviewLocal(LocalRequest(token: saved.id, intent: .remove(1)))
        precondition(denied == nil)
        let clone = try await store.reviewLocal(LocalRequest(token: saved.id, intent: .copy))
        precondition(clone.selection == 1)
        let copy = try await store.applyLocal(clone.id, selected: 1, expected: saved.id)
        precondition(copy.directory.choices.count == 2 && copy.subscriptionUpdated == nil && copy.nextJob == nil)
        let kept = try await store.perform(.clear, expected: copy.id)!
        precondition(kept.subscriptionUpdated != nil && kept.names == saved.names)
        _ = try await store.perform(.clear, expected: kept.id)
        print("Manual nodes, redacted edits, guarded replacement, rollback and independent copies passed")
    }

    private static func groupChecks(_ dir: URL, _ index: TestIndex, _ input: Data) async throws {
        let old = Data(#"{"mode":"global","rules":[],"dns":"cloudflare"}"#.utf8)
        let legacy = try JSONDecoder().decode(RoutePolicy.self, from: old)
        precondition(legacy == RoutePolicy())
        let fast = RouteGroup(name: "PrivateFast", members: [0, 1])
        let backup = RouteGroup(name: "PrivateBackup", strategy: .fallback, members: [0, 1])
        let manual = RouteGroup(strategy: .manual, members: [1, 0])
        let fixed = try manual.resolve([0: 10])
        let second = try backup.resolve([0: 0, 1: 100])
        let tie = try fast.resolve([0: 100, 1: 100])
        precondition(fixed == 1 && second == 1 && tie == 0)
        for bad in ["DST-PORT,53", "DOMAIN,bad.test,direct", "IP-CIDR,0.0.0.0/0", "MATCH,DIRECT", "# empty",
                    String(repeating: "DST-PORT,80\n", count: 65)] {
            precondition((try? MobileRuleSet.parse(bad, action: .block, group: nil)) == nil)
        }
        let rows = try MobileRuleSet.parse("# test\nDOMAIN,hidden.private.test\nDST-PORT,80", action: .proxy, group: backup.id)
        let set = MobileRuleSet(name: "SecretSet", address: "https://private.test/rules?secret=token", rules: rows)
        var policy = RoutePolicy(mode: .rule, dns: .google, rules: [MobileRule(value: "private.test")],
                                 groups: [fast, backup], defaultGroup: fast.id, sets: [set])
        let issues = try policy.conflicts()
        // The suffix fully shadows the domain and partially overlaps port 80.
        precondition(issues.count == 2 && issues[0].kind == "conflict" && issues[0].later == 1)
        precondition(issues[1].kind == "overlap" && issues[1].earlier == 0 && issues[1].later == 2)
        let unresolved = try policy.predict(LabQuery(target: "192.0.2.1", port: 80, network: .tcp))
        precondition(unresolved.needsSniff && unresolved.action == "unknown" && unresolved.index == nil)
        let trace = try policy.predict(LabQuery(target: "elsewhere.test", port: 80, network: .tcp))
        precondition(trace.index == 2 && trace.action == "proxy" && policy.sourceName(at: 2) == set.name)
        policy.sets[0].enabled = false
        precondition(policy.extra.isEmpty && policy.active.count == 1)
        policy.sets[0].enabled = true
        let api = ProfileStore(directory: dir, index: index)
        let original = try await api.perform(.save(.text(input), 0))!
        let summary = try await api.perform(.policy(policy), expected: original.id)!
        let cold = ProfileStore(directory: dir, index: index)
        let restored = try await cold.perform(.restore)!
        precondition(restored.policy == policy && summary.id == restored.id)
        do {
            _ = try await cold.resolveRoutes(expected: restored.id, snapshot: restored.snapshotID) { _ in 0 }
            fatalError("no usable node")
        } catch VPNFailure.selection {}
        let plan = try await cold.resolveRoutes(expected: restored.id, snapshot: restored.snapshotID) { node in
            node.config.contains("first.test") ? 140 : 30
        }
        precondition(plan.choices == [1, 0])
        let keys = TestKeys(), owner = UUID(), generation = UUID()
        let offline = try await cold.prepareDelivery(expected: restored.id, owner: owner, plan: plan, keys: keys)
        let receipt = try ConfigDelivery.validate(offline.wire, owner: owner, keys: keys)
        precondition(offline.accepts(receipt))
        let pending = try await cold.prepareDelivery(expected: restored.id, owner: owner, startGeneration: generation,
                                                     vpn: true, plan: plan, keys: keys)
        let data = try ConfigDelivery.vpn(pending.wire, owner: owner, generation: generation, keys: keys)
        let doc = try JSONSerialization.jsonObject(with: data.config) as! [String: Any]
        let member = (doc["nr_groups"] as! [[String: Any]])[0]
        precondition(data.choices == plan.choices)
        precondition((doc["outbounds"] as! [[String: Any]])[0]["server"] as? String == "second.test")
        precondition((member["outbounds"] as! [[String: Any]])[0]["server"] as? String == "first.test")
        let reversed = Data(String(decoding: input, as: UTF8.self).split(separator: "\n").reversed().joined(separator: "\n").utf8)
        let reorderedDraft = try await cold.reviewLocal(LocalRequest(token: restored.id, intent: .source(.text(reversed), replacing: true)))
        let reordered = try await cold.applyLocal(reorderedDraft.id, selected: reorderedDraft.selection ?? 0, expected: restored.id)
        precondition(reordered.selected == 1 && reorderedDraft.selection == 1 && reordered.policy.groups[0].members == [1, 0])
        do {
            _ = try await cold.reviewLocal(LocalRequest(token: reordered.id, intent: .remove(1)))
            fatalError("group member removed")
        } catch VPNFailure.selection {}
        do {
            _ = try await cold.prepareDelivery(expected: reordered.id, owner: owner, plan: plan, keys: keys)
            fatalError("stale plan issued")
        } catch ProfileError.stale {}
        do {
            let subset = Data(reversed.prefix { $0 != 10 })
            _ = try await cold.reviewLocal(LocalRequest(token: reordered.id, intent: .source(.text(subset), replacing: true)))
            fatalError("lost group member accepted")
        } catch VPNFailure.selection {}
        _ = try await cold.perform(.clear, expected: reordered.id)
        print("Group selection, no fallback, conflict checks, set import, identity remap and frozen delivery passed")
    }

    private static func management(_ dir: URL, _ index: TestIndex) async throws {
        var state = ConnectionState()
        let session = ConnectionState.Session(token: UUID(), owner: UUID(), generation: UUID())
        let first = state.begin()
        state.observe(.connected, session: session, for: first)
        precondition(!state.validatesTraffic(for: session.token))
        for stale in [ConnectionState.Session(token: session.token, owner: UUID(), generation: session.generation),
                      ConnectionState.Session(token: session.token, owner: session.owner, generation: UUID())] {
            state.confirm(stale, for: first)
            precondition(!state.validatesTraffic(for: session.token))
        }
        state.confirm(session, for: first)
        precondition(state.validatesTraffic(for: session.token) && !state.validatesTraffic(for: UUID()))
        let second = state.begin()
        state.observe(.reconnecting, for: second)
        state.observe(.connected, session: session, for: first)
        state.confirm(session, for: first)
        precondition(state.phase == .reconnecting && !state.validatesTraffic(for: session.token))
        state.observe(.connected, session: session, for: second)
        state.confirm(session, for: first)
        precondition(!state.validatesTraffic(for: session.token))
        let store = ProfileStore(directory: dir, index: index)
        let a = "ss://aes-128-gcm:test@alpha.test:443#Tokyo%2001"
        let b = "trojan://test@beta.test:443?security=tls#Singapore"
        let body = Data([a,b].joined(separator: "\n").utf8)
        let initial = "https://demo.test/list?token=first-marker"
        let replacement = "https://demo.test/list?token=second-marker"
        let preview = try await store.reviewSubscription(address: initial, expected: nil) { _ in
            SubscriptionDownload(data: body, usage: SubscriptionUsage("total=999"))
        }
        let saved = try await store.perform(.applySubscription(preview.id, 1))!
        precondition(NodeRegion.code("🇭🇰 Node 8") == "HK" && NodeRegion.code("JP03") == "JP")
        precondition(NodeRegion.code("东京") == "JP" && NodeRegion.code("JP - SG").isEmpty)
        precondition(NodeRegion.code("BUSINESS").isEmpty)
        precondition(saved.regions([1,0]).first { $0.code == "SG" }?.indices == [1])
        precondition(saved.matchingNodes(search: "sing", order: .name, results: [:], family: "Trojan") == [1])
        precondition(saved.matchingNodes(search: "sing", order: .name, results: [:], family: "SS").isEmpty)
        _ = try await store.setRefresh(.hourly, expected: saved.id)
        for ms in [321, 10, 0, 20, 30, 0, 40] {
            try await store.latencies(indices: [1], expected: saved.id, measure: { _ in ms })
        }
        let more = try await store.reviewSubscription(address: "https://another.test/list", expected: saved.id) { _ in
            SubscriptionDownload(data: Data(a.utf8))
        }
        let other = try await store.perform(.applySubscription(more.id, 0), expected: saved.id)!
        let target = saved.directory.active
        let renamed = try await store.perform(.rename("Work", target: target), expected: other.id)!
        precondition(renamed.directory.active == other.directory.active && renamed.directory.choices[0].name == "Work")
        do {
            _ = try await store.reviewSubscription(address: nil, expected: renamed.id, target: target) { _ in
                throw SubscriptionError.download
            }
            fatalError("expected download error")
        } catch SubscriptionError.download {}
        let edit = try await store.reviewSubscription(address: replacement, expected: renamed.id, target: target) { _ in
            SubscriptionDownload(data: body)
        }
        precondition(edit.updating && edit.added == 0 && edit.removed == 0 && edit.selection == 1)
        let after = try await store.perform(.applySubscription(edit.id, 1), expected: renamed.id)!
        precondition(after.snapshotID == other.snapshotID && after.id != renamed.id && after.history.isEmpty)
        let cold = ProfileStore(directory: dir, index: index)
        let rows = try await cold.subscriptions(expected: after.id)
        precondition(rows.count == 2 && rows[0].revision == 2 && rows[1].revision == 1)
        precondition(rows[0].refresh?.usage == nil && rows[0].refresh?.interval == .off)
        precondition(rows[0].refresh?.history?.map(\.origin) == [.edited, .manual, .imported])
        precondition(rows[0].refresh?.history?[1].outcome == .failed)
        let active = try await cold.perform(.activate(target), expected: after.id)!
        let recent = NodeQuality(active.history[1]!, at: Date())
        precondition(recent.samples.count == 6 && recent.successes == 4 && recent.median == 25)
        precondition(NodeQuality(recent.samples, at: Date().addingTimeInterval(7 * 86400)).samples.isEmpty)
        for _ in 0..<13 {
            do {
                _ = try await cold.reviewSubscription(address: nil, expected: active.id) { url in
                    precondition(url.absoluteString == replacement)
                    return SubscriptionDownload(data: body)
                }
                fatalError("expected unchanged")
            } catch SubscriptionError.unchanged {}
        }
        let restored = try await cold.perform(.rollback, expected: active.id)!
        precondition(restored.refresh.history?.count == 12 && restored.refresh.history?.first?.origin == .restored)
        precondition(restored.refresh.usage == nil && restored.nextRefresh == nil)
        let pending = try await cold.reviewSubscription(address: nil, expected: restored.id) { url in
            precondition(url.absoluteString == initial)
            return SubscriptionDownload(data: Data(b.utf8))
        }
        let changed = try await cold.perform(.activate(other.directory.active), expected: restored.id)!
        do {
            _ = try await cold.perform(.applySubscription(pending.id, 0), expected: changed.id)
            fatalError("stale subscription")
        } catch ProfileError.stale {}
        for path in try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) {
            let bytes = try Data(contentsOf: path)
            for marker in ["first-marker","second-marker","history","milliseconds","Tokyo"] {
                precondition(bytes.range(of: Data(marker.utf8)) == nil)
            }
        }
        do {
            _ = try await cold.perform(.removeInactiveSubscription(changed.directory.active), expected: changed.id)
            fatalError("cannot silently remove current")
        } catch ProfileError.stale {}
        let remaining = try await cold.perform(.removeInactiveSubscription(target), expected: changed.id)!
        precondition(remaining.snapshotID == changed.snapshotID && remaining.directory.choices.count == 1)
        _ = try await cold.perform(.clear, expected: remaining.id)
        print("Targeted edits, source rollback, quality history, filters and tunnel evidence passed")
    }

    private static func product(_ dir: URL, _ index: TestIndex) async throws {
        let api = ProfileStore(directory: dir, index: index)
        let info = SubscriptionUsage(" Download=150; UpLoad = 50; total=1000; expire=2000000000; other=1")!
        precondition(info.used == 200 && info.total == 1000 && info.expires == Date(timeIntervalSince1970: 2000000000))
        precondition(SubscriptionUsage("upload=1;upload=2") == nil)
        precondition(SubscriptionUsage("total=0;expire=0;upload=-1") == nil)
        precondition(SubscriptionUsage("download=1")?.used == nil)
        precondition(SubscriptionUsage("upload=9223372036854775807;download=1")?.used == nil)
        let now = Date()
        let sample = LatencySample(milliseconds: 23, date: now)
        precondition(!sample.valid(at: now.addingTimeInterval(-1)) && !sample.valid(at: now.addingTimeInterval(900)))
        precondition(!LatencySample(milliseconds: 0, date: now).valid(at: now.addingTimeInterval(120)))
        let a = "ss://aes-128-gcm:test@alpha.test:443#One"
        let b = "trojan://test@beta.test:443?security=tls#Two"
        let body = Data([a,b].joined(separator: "\n").utf8)
        let url = "https://subscription.test/list?token=private-value"
        let draft = try await api.reviewSubscription(address: url, expected: nil, now: now) { _ in
            SubscriptionDownload(data: body, usage: info)
        }
        let saved = try await api.perform(.applySubscription(draft.id, 1))!
        precondition(saved.refresh.usage == info && saved.nextRefresh == nil)
        _ = try await api.refreshIfDue(expected: saved.id) { _ in fatalError("default download") }
        let star = try await api.setFavorite(true, index: 0, expected: saved.id)
        precondition(star.id == saved.id && star.favorites == [0] && star.previous == nil)
        _ = try await api.latency(index: 1, expected: saved.id) { _ in 48 }
        let scheduled = try await api.setRefresh(.hourly, expected: saved.id)
        precondition(scheduled.nextRefresh == now.addingTimeInterval(3600))
        let cold = ProfileStore(directory: dir, index: index)
        let restored = try await cold.perform(.restore)!
        precondition(restored.favorites == [0] && restored.latency[1]?.milliseconds == 48 && restored.revision == 1)
        _ = try await cold.refreshIfDue(expected: saved.id, now: now.addingTimeInterval(3599)) { _ in fatalError("early download") }
        let fresh = try await cold.refreshIfDue(expected: saved.id, now: now.addingTimeInterval(3600)) { _ in
            SubscriptionDownload(data: body, usage: SubscriptionUsage("upload=5;download=16"))
        }!
        precondition(fresh.refresh.usage?.used == 21 && fresh.id == saved.id && fresh.revision == 1)
        let renamed = Data([b,a.replacingOccurrences(of: "One", with: "New")].joined(separator: "\n").utf8)
        let updated = try await cold.refreshIfDue(expected: saved.id, now: now.addingTimeInterval(7200)) { _ in
            SubscriptionDownload(data: renamed, usage: info)
        }!
        precondition(updated.revision == 2 && updated.selected == 0 && updated.previous == 1)
        precondition(updated.favorites == [1] && updated.latency[0]?.milliseconds == 48)
        let review = try await cold.refreshIfDue(expected: updated.id, now: now.addingTimeInterval(10800)) { _ in
            SubscriptionDownload(data: Data(b.utf8))
        }!
        precondition(review.id == updated.id && review.refresh.outcome == .review && review.names.count == 2)
        let failed = try await cold.refreshIfDue(expected: updated.id, now: now.addingTimeInterval(14400)) { _ in
            throw SubscriptionError.download
        }!
        precondition(failed.refresh.history?.map(\.outcome) == [.failed, .review, .updated, .current, .updated])
        precondition(failed.refresh.history?.first?.origin == .automatic && updated.history[0]?.first?.milliseconds == 48)
        precondition(failed.refresh.outcome == .failed && failed.nextRefresh == now.addingTimeInterval(15300))
        do {
            _ = try await cold.refreshIfDue(expected: updated.id, now: now.addingTimeInterval(15300)) { _ in
                _ = try await cold.setRefresh(.off, expected: updated.id)
                return SubscriptionDownload(data: body)
            }
            fatalError("late refresh after disabling")
        } catch ProfileError.stale {}
        let rolled = try await cold.perform(.rollback, expected: updated.id)!
        precondition(rolled.favorites == [0] && rolled.nextRefresh == nil && rolled.latency[1]?.milliseconds == 48)
        let separate = try await cold.perform(.save(.text(body), 0), expected: rolled.id)!
        precondition(separate.latency.isEmpty && separate.favorites.isEmpty && separate.refresh.usage == nil)
        let again = try await cold.perform(.clear, expected: separate.id)!
        let removed = try await cold.setFavorite(false, index: 0, expected: again.id)
        precondition(removed.favorites.isEmpty && removed.revision == rolled.revision)
        for path in try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) {
            let bytes = try Data(contentsOf: path)
            for marker in ["private-value","alpha.test","favorites","latency","milliseconds"] {
                precondition(bytes.range(of: Data(marker.utf8)) == nil)
            }
        }
        let path = dir.appending(path: again.snapshotID.uuidString + ".nrm")
        try Data([1, 2, 3]).write(to: path)
        let damaged = try await cold.perform(.restore)!
        precondition(damaged.id == again.id && damaged.metadataDamaged && damaged.nextRefresh == nil)
        precondition(damaged.favorites.isEmpty && damaged.latency.isEmpty && damaged.refresh.usage == nil)
        _ = try await cold.perform(.clear, expected: again.id)
        let twins = Data([a, a.replacingOccurrences(of: "One", with: "Copy")].joined(separator: "\n").utf8)
        let two = try await cold.perform(.save(.text(twins), 0))!
        let firstStar = try await cold.setFavorite(true, index: 0, expected: two.id)
        precondition(firstStar.favorites == [0])
        let swapped = try await cold.perform(.select(1), expected: two.id)!
        precondition(swapped.favorites == [0])
        let fewerDraft = try await cold.reviewLocal(LocalRequest(token: swapped.id, intent: .source(.text(body), replacing: true)))
        let fewer = try await cold.applyLocal(fewerDraft.id, selected: fewerDraft.selection ?? 0, expected: swapped.id)
        precondition(fewer.favorites.isEmpty)
        _ = try await cold.perform(.clear, expected: fewer.id)
        let remaining = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        precondition(remaining.isEmpty)
        print("Usage, favorites, encrypted cache, schedule, late response, consent and rollback passed")
    }

    private static func subscriptions(_ directory: URL, _ index: TestIndex) async throws {
        let store = ProfileStore(directory: directory, index: index)
        let address = "https://sub.test/list?token=private-marker"
        for invalid in ["http://sub.test", "https://user:password@sub.test", "file:///tmp/list",
                        "https://sub.test/#test", "https://sub.test:70000", "https://sub.test/\r\nx"] {
            precondition((try? SubscriptionSource.validatedURL(invalid)) == nil)
        }
        let options = URLSessionConfiguration.ephemeral
        options.protocolClasses = [SubscriptionStub.self]
        for path in ["ok", "empty", "denied", "oversized", "length", "redirect"] {
            do {
                let result = try await SubscriptionClient.download(URL(string: "https://sub.test/" + path)!,
                                                                   configuration: options)
                precondition(path == "ok" && result.usage?.used == 12 && result.data == Data("fixture".utf8))
            } catch SubscriptionError.redirect { precondition(path == "redirect") }
              catch SubscriptionError.response { precondition(path == "empty" || path == "denied") }
              catch NodeError.limit { precondition(["length", "oversized"].contains(path)) }
        }
        let a = "ss://aes-128-gcm:test@first.test:443#One"
        let b = "trojan://test@second.test:443?security=tls#Two"
        let original = Data((a + "\n" + b).utf8)
        let reordered = Data((b.replacingOccurrences(of: "Two", with: "Renamed") + "\n" + a).utf8)
        let add = try await store.previewSubscription(address: address, expected: nil) { _ in original }
        let empty = try await store.profileDirectory()
        precondition(empty == nil && add.added == 2)
        let first = try await store.perform(.applySubscription(add.id, 0))!
        let chosen = try await store.perform(.select(1), expected: first.id)!
        let cold = ProfileStore(directory: directory, index: index)
        let saved = try await cold.perform(.restore)!
        precondition(saved.selected == 1 && saved.subscriptionUpdated != nil)
        let draft = try await store.previewSubscription(address: nil, expected: chosen.id) { url in
            precondition(url.absoluteString == address)
            return reordered
        }
        precondition(draft.selection == 0 && draft.added == 0 && draft.removed == 0)
        let current = try await store.perform(.applySubscription(draft.id, 0), expected: chosen.id)!
        precondition(current.selected == 0 && current.names[0] == "Renamed" && current.revision == 3)
        let untouched = try index.read()
        do {
            _ = try await store.previewSubscription(address: nil, expected: current.id) { _ in reordered }
            fatalError("unchanged response replaced the recovery point")
        } catch SubscriptionError.unchanged {}
        do {
            _ = try await store.previewSubscription(address: nil, expected: current.id) { _ in Data("bad".utf8) }
            fatalError("invalid update")
        } catch is NodeError {}
        let missing = try await store.previewSubscription(address: nil, expected: current.id) { _ in Data(a.utf8) }
        precondition(missing.selection == nil && missing.removed == 1)
        await store.discardPreview(missing.id)
        do {
            _ = try await store.perform(.applySubscription(missing.id, 0), expected: current.id)
            fatalError("discarded draft")
        } catch ProfileError.stale {}
        let duplicate = try await store.previewSubscription(address: nil, expected: current.id) { _ in
            Data((b + "\n" + b.replacingOccurrences(of: "Two", with: "Duplicate")).utf8)
        }
        precondition(duplicate.selection == nil)
        await store.discardPreview(duplicate.id)
        let rejecting = ProfileStore(directory: directory, index: index) { node in
            guard node.protocolName == "trojan" else { throw NodeError.kernel }
        }
        let badDraft = try await rejecting.previewSubscription(address: nil, expected: current.id) { _ in original }
        do {
            _ = try await rejecting.perform(.applySubscription(badDraft.id, 0), expected: current.id)
            fatalError("candidate rejected by kernel was saved")
        } catch NodeError.kernel {}
        let ms = try await store.latency(index: 1, expected: current.id) { node in
            do {
                _ = try await store.latency(index: 0, expected: current.id) { _ in 12 }
                fatalError("overlapping probe")
            } catch SubscriptionError.latency {}
            precondition(node.protocolName == "shadowsocks")
            return 42
        }
        let after = try index.read()
        precondition(ms == 42 && after == untouched)
        for path in try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil) {
            let bytes = try Data(contentsOf: path)
            precondition(bytes.range(of: Data("private-marker".utf8)) == nil)
        }
        precondition(after?.range(of: Data("private-marker".utf8)) == nil)
        do {
            _ = try await store.previewSubscription(address: nil, expected: current.id) { _ in
                _ = try await store.perform(.rollback, expected: current.id)
                return original
            }
            fatalError("stale fetch committed")
        } catch ProfileError.stale {}
        let rolled = try await store.perform(.restore)!
        precondition(rolled.selected == 1 && rolled.subscriptionUpdated != nil)
        do {
            _ = try await store.latency(index: 0, expected: rolled.id) { _ in
                _ = try await store.perform(.clear, expected: rolled.id)
                return 23
            }
            fatalError("stale latency")
        } catch ProfileError.stale {}
        let mixed = Data([a, "vmess://example", b, "ss://aes-128-gcm:test@third.test:443#Three"].joined(separator: "\n").utf8)
        let partial = try await store.previewSubscription(address: address, expected: nil) { _ in mixed }
        precondition(partial.needsConsent && partial.skipped == 1 && partial.names == ["One","Two","Three"])
        do {
            _ = try await store.perform(.applySubscription(partial.id, 1))
            fatalError("missing approval for incomplete list")
        } catch NodeError.unsupported {}
        let selected = try await store.perform(.applySubscription(partial.id, 1, approveExtraction: true))!
        let loaded = try await cold.perform(.restore)!
        precondition(loaded.selected == 1 && loaded.id == selected.id)
        do {
            _ = try await cold.previewSubscription(address: nil, expected: loaded.id) { _ in mixed }
            fatalError("raw subscription was not preserved")
        } catch SubscriptionError.unchanged {}
        let yaml = """
        proxies:
          - {name: Example, type: ss, server: first.test, port: 443, cipher: aes-128-gcm, password: test}
        rules: [MATCH,DIRECT]
        """
        let exported = try await cold.previewSubscription(address: nil, expected: loaded.id) { _ in Data(yaml.utf8) }
        precondition(exported.needsConsent && exported.clash && exported.selection == nil)
        await cold.discardPreview(exported.id)
        let baseline = try index.read()
        for indices in [[], [0, 0], [0, 3], [-1]] {
            do {
                try await store.latencies(indices: indices, expected: selected.id, measure: { _ in fatalError("bad plan ran") })
                fatalError("invalid plan accepted")
            } catch NodeError.invalid {}
        }
        let state = OSAllocatedUnfairLock(initialState: (active: 0, high: 0, calls: 0))
        let results = try await store.latencies(indices: [2, 1, 0], expected: selected.id, measure: { node in
            state.withLock { $0.active += 1; $0.high = max($0.high, $0.active); $0.calls += 1 }
            defer { state.withLock { $0.active -= 1 } }
            // Hold the first job until its peer enters to verify true overlap.
            for _ in 0..<100 where state.withLock({ $0.high }) < 2 {
                try await Task.sleep(for: .milliseconds(5))
            }
            if node.protocolName == "trojan" { throw SubscriptionError.latency }
            return node.config.contains("third.test") ? 11 : 25
        })
        precondition(state.withLock { $0.high == 2 && $0.calls == 3 && $0.active == 0 })
        precondition(results == [2:11, 0:25, 1:0])
        precondition(loaded.matchingNodes(search: "", order: .latency, results: results) == [2,0,1])
        precondition(loaded.matchingNodes(search: "SS", order: .name, results: results) == [0,2])
        precondition(loaded.matchingNodes(search: "two TLS", order: .original, results: results) == [1])
        precondition(loaded.matchingNodes(search: "absent", order: .original, results: results).isEmpty)
        let started = OSAllocatedUnfairLock(initialState: 0)
        let cancelled = Task {
            try await store.latencies(indices: [0,1,2], expected: selected.id, measure: { _ in
                started.withLock { $0 += 1 }
                try await Task.sleep(for: .seconds(8))
                return 1
            })
        }
        for _ in 0..<200 where started.withLock({ $0 }) < 2 { try await Task.sleep(for: .milliseconds(5)) }
        cancelled.cancel()
        do {
            _ = try await cancelled.value
            fatalError("cancelled queue continued")
        } catch is CancellationError {}
        precondition(started.withLock { $0 } == 2)
        let unchanged = try index.read()
        precondition(unchanged == baseline)
        let completed = OSAllocatedUnfairLock(initialState: 0)
        do {
            try await store.latencies(indices: [2, 0, 1], expected: selected.id, measure: { _ in 12 }, progress: { event in
                if case .finished = event {
                    completed.withLock { $0 += 1 }
                    _ = try? await store.perform(.clear, expected: selected.id)
                }
            })
            fatalError("stale batch")
        } catch ProfileError.stale {}
        precondition(completed.withLock { $0 } == 1)
        print("Reviewed extraction, cold restart, two workers, sorting, failure isolation, cancellation and stale batch passed")
        print("HTTPS fixture, preview, selection, encrypted refresh, rollback and stale latency passed")
    }

    private static func multiple(_ store: ProfileStore, _ input: Data) async throws {
        let a = try await store.perform(.save(.text(input), 1))!
        let renamed = try await store.perform(.rename("Work"), expected: a.id)!
        let b = try await store.perform(.save(.text(input), 0), expected: renamed.id)!
        let updatedDraft = try await store.reviewLocal(LocalRequest(token: b.id, intent: .source(.text(input), replacing: true)))
        let updated = try await store.applyLocal(updatedDraft.id, selected: updatedDraft.selection ?? 0, expected: b.id)
        let switched = try await store.perform(.activate(a.directory.active), expected: updated.id)!
        precondition(switched.directory.name == "Work" && switched.revision == 1 && switched.selected == 1)
        precondition(switched.snapshotID == a.snapshotID && switched.id != a.id)
        let keys = TestKeys()
        let owner = UUID()
        func rejected(_ action: () throws -> Data) {
            do { _ = try action(); fatalError("delivery accepted") } catch {}
        }
        let first = try await store.prepareDelivery(expected: switched.id, owner: owner, keys: keys)
        precondition(first.wire.range(of: Data("second.test".utf8)) == nil)
        let reply = try ConfigDelivery.validate(first.wire, owner: owner, keys: keys)
        precondition(first.accepts(reply) && !first.accepts(Data([1])))
        rejected { try ConfigDelivery.validate(first.wire, owner: owner, keys: keys) }
        let generation = UUID()
        let offline = try await store.prepareDelivery(expected: switched.id, owner: owner, keys: keys)
        rejected { try ConfigDelivery.selected(offline.wire, owner: owner, generation: generation, keys: keys) }
        func startRequest() async throws -> Data {
            try await store.prepareDelivery(expected: switched.id, owner: owner, startGeneration: generation, keys: keys).wire
        }
        func vpnRequest() async throws -> Data {
            try await store.prepareDelivery(expected: switched.id, owner: owner, startGeneration: generation,
                                            vpn: true, keys: keys).wire
        }
        let lab = try await startRequest()
        rejected { try ConfigDelivery.vpn(lab, owner: owner, generation: generation, keys: keys).config }
        let wrongMode = try await vpnRequest()
        rejected { try ConfigDelivery.selected(wrongMode, owner: owner, generation: generation, keys: keys) }
        let wrongRun = try await vpnRequest()
        rejected { try ConfigDelivery.vpn(wrongRun, owner: owner, generation: UUID(), keys: keys).config }
        let vpn = try await vpnRequest()
        let payload = try ConfigDelivery.vpn(vpn, owner: owner, generation: generation, keys: keys)
        precondition(payload.snapshot == switched.snapshotID && payload.profile == switched.directory.active)
        rejected { try ConfigDelivery.vpn(vpn, owner: owner, generation: generation, keys: keys).config }
        let wrongPurpose = try await startRequest()
        rejected { try ConfigDelivery.validate(wrongPurpose, owner: owner, keys: keys) }
        let wrongGeneration = try await startRequest()
        rejected { try ConfigDelivery.selected(wrongGeneration, owner: owner, generation: UUID(), keys: keys) }
        let start = try await startRequest()
        let config = try ConfigDelivery.selected(start, owner: owner, generation: generation, keys: keys)
        let intended = try NodeCompilation.compile(input, selected: 1)
        precondition(config == Data(intended.config.utf8))
        rejected { try ConfigDelivery.selected(start, owner: owner, generation: generation, keys: keys) }
        let wrong = try await store.prepareDelivery(expected: switched.id, owner: owner, keys: keys)
        precondition(!wrong.accepts(reply))
        rejected { try ConfigDelivery.validate(wrong.wire, owner: UUID(), keys: keys) }
        let late = try await store.prepareDelivery(expected: switched.id, owner: owner, keys: keys)
        rejected { try ConfigDelivery.validate(late.wire, owner: owner, keys: keys, now: Date().addingTimeInterval(31)) }
        let changed = try await store.prepareDelivery(expected: switched.id, owner: owner, keys: keys)
        var bad = changed.wire
        bad[bad.count/2] ^= 1
        rejected { try ConfigDelivery.validate(bad, owner: owner, keys: keys) }
        let stale = try await store.prepareDelivery(expected: switched.id, owner: owner, keys: keys)
        let back = try await store.perform(.activate(b.directory.active), expected: switched.id)!
        rejected { try ConfigDelivery.validate(stale.wire, owner: owner, keys: keys) }
        precondition(back.revision == 2 && back.previous == 1)
        do {
            _ = try await store.prepareDelivery(expected: switched.id, owner: owner, keys: keys)
            fatalError("stale request")
        } catch ProfileError.stale {}
        let remaining = try await store.perform(.clear, expected: back.id)!
        precondition(remaining.directory.name == "Work" && remaining.selected == 1)
        var latest = remaining
        for _ in 1..<ProfileStore.capacity {
            latest = try await store.perform(.save(.text(input),0), expected: latest.id)!
        }
        do {
            _ = try await store.perform(.save(.text(input),0), expected: latest.id)
            fatalError("profile limit")
        } catch ProfileError.full {}
        print("Profile migration, isolation, capacity, encrypted delivery and replay guards passed")
    }
}

// URL loading fixture. Intercept every request so a test cannot reach a network.
private final class SubscriptionStub: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        let url = request.url!
        let path = url.lastPathComponent
        let status = path == "denied" ? 401 : (path == "redirect" ? 302 : 200)
        let headers = path == "length" ? ["Content-Length": "999999"] : ["Subscription-Userinfo": "upload=5;download=7"]
        let http = HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: headers)!
        precondition(request.url?.host == "sub.test")
        if path == "redirect" {
            let other = URLRequest(url: URL(string: "https://redirect.test/refused")!)
            client?.urlProtocol(self, wasRedirectedTo: other, redirectResponse: http)
            return
        }
        client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
        if path != "empty" {
            let bytes = path == "oversized" ? Data(repeating: 1, count: NodeCompilation.limit + 1) : Data("fixture".utf8)
            let rules = Data("DOMAIN,old.example.test\nDOMAIN,new.example.test".utf8)
            client?.urlProtocol(self, didLoad: path == "rules" ? rules : bytes)
        }
        client?.urlProtocolDidFinishLoading(self)
    }
}
