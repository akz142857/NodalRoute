import Foundation
@preconcurrency import NetworkExtension

// One manager per app. Never adopt a legacy probe or another installation.
// Only opaque IDs and compensation state are retained across app launches.
@MainActor
final class SystemVPN: VPNBackend {
    private struct Journal: Codable {
        let run: VPNRun
        let prior: VPNPrior
        var wrote = false
        var requested = false
        var ready = false
        var connected: Date?
    }
    private static let ownerKey = "vpn.owner.1"
    private static let journalKey = "vpn.journal.1"
    let owner: UUID
    private var journal: Journal? {
        didSet {
            if let journal { UserDefaults.standard.set(try? JSONEncoder().encode(journal), forKey: Self.journalKey) }
            else { UserDefaults.standard.removeObject(forKey: Self.journalKey) }
        }
    }
    var run: VPNRun? { journal?.run }
    private let provider = Bundle.main.bundleIdentifier! + ".PacketTunnel"
    private let store = ProfileStore.shared
    // Retain the manager that owns the connection while awaiting its callbacks.
    private var observed: NETunnelProviderManager?
    private var expectedPolicy: ActivePolicy?
    private var expectedChoices: [Int]?

    init() {
        let defaults = UserDefaults.standard
        owner = defaults.string(forKey: Self.ownerKey).flatMap(UUID.init(uuidString:)) ?? UUID()
        if let data = defaults.data(forKey: Self.journalKey) {
            journal = try? JSONDecoder().decode(Journal.self, from: data)
        }
    }

    private func owned(_ manager: NETunnelProviderManager) -> Bool {
        guard let config = manager.protocolConfiguration as? NETunnelProviderProtocol,
              config.providerBundleIdentifier == provider,
              config.providerConfiguration?.count == 1,
              config.providerConfiguration?["vpn"] as? String == owner.uuidString,
              manager.localizedDescription == "NodalRoute", config.serverAddress == "NodalRoute",
              config.username == nil, config.passwordReference == nil, config.proxySettings == nil,
              !config.includeAllNetworks, !config.enforceRoutes, !manager.isOnDemandEnabled,
              manager.onDemandRules?.isEmpty != false else { return false }
        return UserDefaults.standard.string(forKey: Self.ownerKey) == owner.uuidString
    }

    private func load() async throws -> NETunnelProviderManager? {
        let list = try await NETunnelProviderManager.loadAllFromPreferences()
        guard !list.isEmpty else { return nil }
        guard list.count == 1, let item = list.first, owned(item) else { throw VPNFailure.ownership }
        return item
    }

    func inspect() async throws -> ConnectionState.Phase {
        #if targetEnvironment(simulator)
        return .unavailable
        #else
        let manager = try await load()
        observed = manager
        guard let manager else { return .absent }
        return Self.phase(manager)
        #endif
    }

    static func phase(_ manager: NETunnelProviderManager) -> ConnectionState.Phase {
        guard manager.isEnabled else { return .disabled }
        switch manager.connection.status {
        case .invalid: return .invalid
        case .disconnected: return .disconnected
        case .connecting: return .connecting
        case .connected: return .connected
        case .reasserting: return .reconnecting
        case .disconnecting: return .disconnecting
        @unknown default: return .unknown
        }
    }

    private func session(_ expected: VPNRun) async throws -> NETunnelProviderSession {
        guard let manager = try await load(), manager.isEnabled, run == expected,
              let session = manager.connection as? NETunnelProviderSession else { throw VPNFailure.ownership }
        observed = manager
        return session
    }

    private func verifyProfile(token: UUID, run: VPNRun) async throws {
        guard self.run == run, let summary = try? await store.currentSummary(expected: token),
              summary.snapshotID == run.snapshot else { throw VPNFailure.changed }
        expectedPolicy = summary.policy.active
    }

    func prepare(_ next: VPNRun, token: UUID, replacing previous: VPNRun?,
                 incumbents: [Int]?) async throws -> ProfileStore.RoutingPlan? {
        #if NR_STORE
        await PurchaseAccess.shared.refresh()
        guard PurchaseAccess.shared.permitsStart else { throw VPNFailure.access }
        #endif
        guard next.owner == owner, run == previous else { throw VPNFailure.ownership }
        do {
            return try await store.resolveRoutes(expected: token, snapshot: next.snapshot,
                                                 switching: previous != nil, incumbents: incumbents)
        } catch ProfileError.stale { throw VPNFailure.changed }
          catch let issue as VPNFailure { throw issue }
          catch SubscriptionError.latency { throw VPNFailure.selection }
          catch { throw VPNFailure.configuration }
    }

    func start(_ next: VPNRun, token: UUID, plan: ProfileStore.RoutingPlan?) async throws {
        guard next.owner == owner, run == nil, let plan else { throw VPNFailure.ownership }
        #if NR_STORE
        guard PurchaseAccess.shared.permitsStart else { throw VPNFailure.access }
        #endif
        let saved = try await load()
        let manager = saved ?? NETunnelProviderManager()
        if saved == nil {
            let config = NETunnelProviderProtocol()
            config.providerBundleIdentifier = provider
            config.serverAddress = "NodalRoute"
            config.providerConfiguration = ["vpn": owner.uuidString]
            manager.protocolConfiguration = config
            manager.localizedDescription = "NodalRoute"
        } else {
            guard manager.connection.status == .disconnected else { throw VPNFailure.ownership }
        }
        let prior: VPNPrior = saved == nil ? .absent : manager.isEnabled ? .enabled : .disabled
        UserDefaults.standard.set(owner.uuidString, forKey: Self.ownerKey)
        expectedChoices = plan.choices
        journal = Journal(run: next, prior: prior)
        try await verifyProfile(token: token, run: next)
        if prior != .enabled {
            manager.isEnabled = true
            do { try await manager.saveToPreferences() } catch { throw VPNFailure.authorization }
            journal?.wrote = true
        }
        let idle = try await session(next)
        guard idle.status == .disconnected else { throw VPNFailure.ownership }
        // Do not bypass the M1 receipt gate. Starting uses a different,
        // single-use envelope, bound to this run and the VPN purpose.
        do {
            // Wake a cold provider without issuing any shared credential.
            // Only retry the nonce challenge. Never replay the sealed config.
            for attempt in 0..<2 {
                let hello = DeliveryHello()
                do {
                    let reply = try await message(hello.request, on: idle, timeout: 3)
                    guard hello.accepts(reply) else { throw VPNFailure.delivery }
                    break
                } catch VPNFailure.unresponsive where attempt == 0 {
                    guard idle.status == .disconnected, run == next else { throw VPNFailure.ownership }
                }
            }
            let recipient = try await session(next)
            guard recipient.status == .disconnected else { throw VPNFailure.ownership }
            try await verifyProfile(token: token, run: next)
            let check = try await store.prepareDelivery(expected: token, owner: owner, plan: plan)
            defer { SharedDeliveryKeys.shared.revoke(check.id) }
            guard recipient.status == .disconnected, run == next else { throw VPNFailure.ownership }
            let reply = try await message(check.wire, on: recipient, timeout: 12)
            guard check.accepts(reply), try SharedDeliveryKeys.shared.isAbsent(check.id),
                  recipient.status == .disconnected else { throw VPNFailure.delivery }
        } catch VPNFailure.unresponsive { throw VPNFailure.receipt }
          catch let reason as VPNFailure { throw reason }
          catch ProfileError.stale { throw VPNFailure.changed }
          catch { throw VPNFailure.delivery }

        try await verifyProfile(token: token, run: next)
        let pending = try await store.prepareDelivery(expected: token, owner: owner,
                                                       startGeneration: next.generation, vpn: true, plan: plan)
        defer { SharedDeliveryKeys.shared.revoke(pending.id) }
        let active = try await session(next)
        try await verifyProfile(token: token, run: next)
        guard active.status == .disconnected else { throw VPNFailure.ownership }
        #if NR_STORE
        guard PurchaseAccess.shared.permitsStart else { throw VPNFailure.access }
        #endif
        try active.startTunnel(options: ["delivery": pending.wire as NSData, "run": owner.uuidString as NSString,
                                         "generation": next.generation.uuidString as NSString])
        journal?.requested = true
        let end = ContinuousClock.now.advanced(by: .seconds(24))
        var observedStart = false
        while active.status != .connected {
            if active.status == .connecting || active.status == .reasserting { observedStart = true }
            guard ContinuousClock.now < end else { throw VPNFailure.timeout }
            guard active.status != .invalid, active.status != .disconnecting,
                  !(observedStart && active.status == .disconnected) else { throw VPNFailure.startup }
            try await Task.sleep(for: .milliseconds(150))
        }
        journal?.connected = active.connectedDate
        guard try SharedDeliveryKeys.shared.isAbsent(pending.id) else { throw VPNFailure.delivery }
        // Status notifications may have arrived during the asynchronous start.
        // Re-read the exact manager before associating a live extension report.
        let confirmed = try await session(next)
        guard confirmed.status == .connected, active.status == .connected,
              confirmed.connectedDate == active.connectedDate else { throw VPNFailure.ownership }
        try await verifyProfile(token: token, run: next)
    }

    // Each callback owns a separate slot. A late reply cannot fulfill the
    // next poll, and a provider which vanishes cannot suspend the UI forever.
    private final class Inbox { var reply: Data? }
    private func message(_ data: Data, on session: NETunnelProviderSession, timeout: Int) async throws -> Data {
        let inbox = Inbox()
        do {
            try session.sendProviderMessage(data) { [weak inbox] response in
                Task { @MainActor in inbox?.reply = response ?? Data() }
            }
        } catch { throw VPNFailure.unresponsive }
        let deadline = ContinuousClock.now.advanced(by: .seconds(timeout))
        while ContinuousClock.now < deadline {
            if let reply = inbox.reply {
                guard !reply.isEmpty, reply.count <= 4096 else { throw VPNFailure.unresponsive }
                return reply
            }
            try await Task.sleep(for: .milliseconds(50))
        }
        throw VPNFailure.unresponsive
    }

    func report(_ query: VPNQuery) async throws -> VPNReport {
        guard let run, query.owner == owner, run.generation == query.generation,
              journal?.requested == true else { throw VPNFailure.ownership }
        guard let manager = observed, owned(manager), manager.isEnabled,
              let active = manager.connection as? NETunnelProviderSession else { throw VPNFailure.ownership }
        guard active.status == .connected else { throw VPNFailure.unresponsive }
        let reply = try await message(JSONEncoder().encode(query), on: active, timeout: 2)
        guard let report = try? JSONDecoder().decode(VPNReport.self, from: reply),
              self.observed === manager, owned(manager), manager.isEnabled,
              report.elapsed.isFinite, (0...1e10).contains(report.elapsed),
              report.health?.follows(nil) != false,
              report.query == query, report.snapshot == run.snapshot, self.run == run,
              expectedPolicy == nil || report.policy == expectedPolicy,
              expectedChoices == nil || report.choices == expectedChoices,
              active.status == .connected else { throw VPNFailure.ownership }
        if journal?.ready != true {
            journal?.connected = active.connectedDate
            journal?.ready = true
        }
        return report
    }

    func stop(_ expected: VPNRun) async throws {
        guard run == expected, expected.owner == owner else { throw VPNFailure.ownership }
        guard let manager = try await load() else { return }
        let active = manager.connection
        if active.status == .disconnected { return }
        guard manager.isEnabled, journal?.requested == true, run == expected else { throw VPNFailure.ownership }
        if active.status != .disconnecting {
            if active.status == .connected {
                // A matching system start time also allows stopping a hung provider.
                if journal?.connected == nil || journal?.connected != active.connectedDate {
                    observed = manager
                    _ = try await report(expected.query())
                    guard active.status == .connected, run == expected else { throw VPNFailure.ownership }
                }
            } else {
                guard active.status == .connecting || active.status == .reasserting else { throw VPNFailure.ownership }
            }
            active.stopVPNTunnel()
        }
        let deadline = ContinuousClock.now.advanced(by: .seconds(10))
        while active.status != .disconnected {
            guard ContinuousClock.now < deadline else { throw VPNFailure.cleanup }
            try await Task.sleep(for: .milliseconds(150))
        }
    }

    func finish(_ expected: VPNRun) async throws {
        guard let journal, journal.run == expected, expected.owner == owner else { throw VPNFailure.ownership }
        if let manager = try await load() {
            guard run == expected, manager.connection.status == .disconnected else { throw VPNFailure.cleanup }
            // Undo only changes made by an unsuccessful attempt. Explicit
            // disconnect keeps the approved, reusable configuration installed.
            switch journal.prior.recovery(wrote: journal.wrote, ready: journal.ready, enabled: manager.isEnabled) {
            case .keep: break
            case .remove:
                try await manager.removeFromPreferences()
                guard try await load() == nil else { throw VPNFailure.cleanup }
            case .disable:
                manager.isEnabled = false
                try await manager.saveToPreferences()
                guard let restored = try await load(), !restored.isEnabled,
                      restored.connection.status == .disconnected else { throw VPNFailure.cleanup }
            }
        }
        guard run == expected else { throw VPNFailure.ownership }
        self.journal = nil
        expectedPolicy = nil
        expectedChoices = nil
        observed = nil
    }
}
