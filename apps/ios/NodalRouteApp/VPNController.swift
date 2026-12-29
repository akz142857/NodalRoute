import Foundation
import Combine
import Darwin

struct VPNRun: Codable, Equatable, Sendable {
    let owner: UUID
    let generation: UUID
    let snapshot: UUID

    func query() -> VPNQuery { VPNQuery(owner: owner, generation: generation, nonce: UUID()) }
}

struct VPNMetrics: Equatable, Sendable {
    let sampledAt = Date()
    let policy: ActivePolicy?
    let choices: [Int]?
    let dnsPackets: DNSPackets?
    let memory: MemorySample?
    let seconds: Int
    let up: UInt64
    let down: UInt64
    let uploadRate: Double?
    let downloadRate: Double?
}

enum VPNPrior: String, Codable, CaseIterable {
    case absent, disabled, enabled
    enum Recovery { case keep, remove, disable }

    // Caller must first re-read and match a disconnected, owned manager.
    func recovery(wrote: Bool, ready: Bool, enabled: Bool) -> Recovery {
        guard wrote, !ready, enabled else { return .keep }
        switch self {
        case .absent: return .remove
        case .disabled: return .disable
        case .enabled: return .keep
        }
    }
}

enum VPNFailure: String, Error, Equatable {
    case access, selection, configuration, receipt, timeout
    case ownership, authorization, delivery, startup, interrupted, unresponsive, cleanup, changed
}

@MainActor
protocol VPNBackend: AnyObject {
    var owner: UUID { get }
    var run: VPNRun? { get }
    func inspect() async throws -> ConnectionState.Phase
    func prepare(_ run: VPNRun, token: UUID, replacing: VPNRun?, incumbents: [Int]?) async throws -> ProfileStore.RoutingPlan?
    func start(_ run: VPNRun, token: UUID, plan: ProfileStore.RoutingPlan?) async throws
    func stop(_ run: VPNRun) async throws
    func report(_ query: VPNQuery) async throws -> VPNReport
    func finish(_ run: VPNRun) async throws
}

// The controller serializes write operations. An old read may still complete
// after a user action, but its epoch can no longer publish status or counters.
@MainActor
final class VPNController: ObservableObject {
    enum Stage: String, Equatable {
        case checking, idle, starting, online, reconnecting, stopping, unavailable, blocked
    }
    @Published private(set) var stage: Stage = .checking {
        didSet {
            guard oldValue != stage else { return }
            events = Array((events + [stage]).suffix(12))
        }
    }
    @Published private(set) var system: ConnectionState.Phase = .unknown
    @Published private(set) var switchFailure: VPNFailure?
    @Published private(set) var problem: VPNFailure?
    @Published private(set) var metrics: VPNMetrics?
    @Published private(set) var busy = false
    @Published private(set) var runningSnapshot: UUID?
    private let backend: any VPNBackend
    private var epoch = UUID()
    private var reading: UUID?
    // Validation survives transient outages, scene changes and status events.
    // Only visible consecutive samples may be used to derive rates.
    private var last: VPNReport?
    private var observations: SessionObservations?
    private var missed = 0
    private var settling = false
    @Published private(set) var exitResult: ExitObservation?
    @Published private(set) var events: [Stage] = []
    @Published private(set) var monitorState: MonitorState = .waiting
    enum MonitorState { case waiting, healthy, confirming, unavailable, switching, switched }
    private var failedChoices: [Int]?
    private var retryAfter: ContinuousClock.Instant?
    private var exitTaskID: UUID?
    var ruleHits: [UInt64]? { metrics == nil ? nil : last?.hits }

    struct ExitObservation {
        let address: String
        let host: String
        let measured: Date
        let matches: Bool?
        let revision: Int
        let wakes: Int

        static func parse(_ value: String) throws -> String {
            let ip = value.trimmingCharacters(in: .whitespacesAndNewlines)
            guard ip.utf8.count < 64, !ip.utf8.contains(0) else { throw VPNFailure.configuration }
            var v4 = in_addr(), v6 = in6_addr()
            var bytes = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            if inet_pton(AF_INET, ip, &v4) == 1 {
                guard inet_ntop(AF_INET, &v4, &bytes, socklen_t(INET6_ADDRSTRLEN)) != nil else { throw VPNFailure.configuration }
            } else {
                guard inet_pton(AF_INET6, ip, &v6) == 1,
                      inet_ntop(AF_INET6, &v6, &bytes, socklen_t(INET6_ADDRSTRLEN)) != nil else { throw VPNFailure.configuration }
            }
            return String(decoding: bytes.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        }
    }

    func clearExitObservation() {
        exitTaskID = nil
        exitResult = nil
    }

    func observeExit(url: URL, expected: String, snapshot: UUID,
                     fetch: @Sendable (URL) async throws -> Data = {
                         try await SubscriptionClient.download($0, configuration: .ephemeral, limit: 128).data
                     }) async throws {
        clearExitObservation()
        try Task.checkCancellation()
        let request = UUID(), start = epoch
        exitTaskID = request
        let target = try SubscriptionSource.validatedURL(url.absoluteString)
        guard let host = target.host, target.query == nil else { throw VPNFailure.configuration }
        let desired = expected.isEmpty ? nil : try ExitObservation.parse(expected)
        guard let before = last, stage == .online, !busy, before.snapshot == snapshot,
              let health = before.health else { throw VPNFailure.changed }
        let data = try await fetch(target)
        try Task.checkCancellation()
        guard request == exitTaskID, start == epoch else { throw VPNFailure.changed }
        let prior = last?.query
        await refresh()
        guard request == exitTaskID, start == epoch, stage == .online, !busy, !Task.isCancelled,
              let after = last, after.query != prior, after.snapshot == snapshot,
              after.query.generation == before.query.generation, after.query.owner == before.query.owner,
              let fresh = after.health, fresh.revision == health.revision, fresh.wakes == health.wakes,
              fresh.sleeps == health.sleeps, after.elapsed > before.elapsed,
              after.up > before.up, after.down > before.down, data.count <= 128,
              let value = String(data: data, encoding: .utf8) else { throw VPNFailure.changed }
        let address = try ExitObservation.parse(value)
        exitResult = ExitObservation(address: address, host: host, measured: Date(),
            matches: desired.map { $0 == address }, revision: fresh.revision, wakes: fresh.wakes)
    }

    func monitor(_ profile: ProfileSummary, store: ProfileStore = .shared,
                 measure: @escaping ProfileStore.Measure = NodeCompilation.measure) async {
        let groups = profile.policy.required
        guard profile.policy.monitor == true, groups.contains(where: { $0.strategy != .manual }),
              !busy, stage == .online, let active = backend.run, active.snapshot == profile.snapshotID,
              let current = metrics?.choices, current.count == groups.count, let health = last?.health,
              retryAfter.map({ $0 <= .now }) ?? true else { return }
        let start = epoch
        do {
            let verified = try await store.currentSummary(expected: profile.id)
            guard verified.snapshotID == profile.snapshotID, verified.policy.monitor == true,
                  !verified.metadataDamaged, epoch == start, backend.run == active,
                  stage == .online, !busy else { throw VPNFailure.changed }
            let indices = Set(groups.filter { $0.strategy != .manual }.flatMap(\.members))
            let samples = try await store.latencies(indices: indices.sorted(), expected: profile.id, measure: measure)
            try Task.checkCancellation()
            guard !busy, epoch == start, backend.run == active, stage == .online,
                  last?.health?.revision == health.revision, last?.health?.wakes == health.wakes,
                  last?.health?.sleeps == health.sleeps else { return }
            var failures = [Int]()
            for (i, group) in groups.enumerated() where group.strategy != .manual {
                guard group.members.contains(current[i]) else { throw VPNFailure.ownership }
                if (samples[current[i]] ?? 0) == 0 {
                    guard group.members.contains(where: { (samples[$0] ?? 0) > 0 }) else { throw VPNFailure.selection }
                    failures.append(i)
                }
            }
            guard !failures.isEmpty else { failedChoices = nil; monitorState = .healthy; return }
            guard failures == failedChoices else { failedChoices = failures; monitorState = .confirming; return }
            failedChoices = nil
            monitorState = .switching
            // A second full preflight must independently choose replacements.
            await connect(token: profile.id, snapshot: active.snapshot, reconnect: true,
                          automatic: (failures, health.revision, store))
            retryAfter = .now.advanced(by: .seconds(180))
            monitorState = stage == .online && backend.run != active ? .switched : .unavailable
        } catch {
            if start == epoch { failedChoices = nil; monitorState = .unavailable }
        }
    }

    #if DEBUG || NR_M3_CHECKS
    private static let trialKey = "m3.trial.1"
    @Published private(set) var trial: StabilityTrial? {
        didSet {
            guard oldValue != trial else { return }
            if let trial { trialDefaults?.set(try? JSONEncoder().encode(trial), forKey: Self.trialKey) }
            else { trialDefaults?.removeObject(forKey: Self.trialKey) }
        }
    }
    private var trialDefaults: UserDefaults?
    private var timing: (run: VPNRun, start: ContinuousClock.Instant)?
    private var trialRun: VPNRun?

    func loadTrial(_ defaults: UserDefaults) {
        guard trialDefaults == nil else { return }
        trialDefaults = defaults
        if let data = defaults.data(forKey: Self.trialKey) {
            trial = try? JSONDecoder().decode(StabilityTrial.self, from: data)
        }
    }

    func setTrial(snapshot: UUID?) {
        guard !busy, snapshot == nil || canConnect else { return }
        timing = nil
        trialRun = nil
        trial = snapshot.map(StabilityTrial.init(snapshot:))
    }

    func checkExit(domain: String, snapshot: UUID) async throws -> ExitChallenge.Evidence {
        let challenge = try ExitChallenge(domain: domain)
        let current = epoch
        let old = last?.query
        await refresh()
        guard !busy, stage == .online, current == epoch, trial?.matches(snapshot) == true,
              let before = last, before.snapshot == snapshot, before.query != old else { throw VPNFailure.changed }
        let body = try await SubscriptionClient.fetch(challenge.url).data
        try Task.checkCancellation()
        let prior = last?.query
        await refresh()
        guard !Task.isCancelled, current == epoch, !busy, stage == .online, trial?.matches(snapshot) == true,
              let after = last, after.query != prior else { throw VPNFailure.changed }
        let result = try challenge.confirm(body, before: before, after: after)
        trial?.record(result)
        return result
    }
    #endif

    init(backend: any VPNBackend) { self.backend = backend }
    var canStop: Bool { !busy && problem != .ownership && backend.run != nil && [.online, .reconnecting, .blocked].contains(stage) }
    var canConnect: Bool { !busy && stage == .idle && backend.run == nil }
    var permitsChanges: Bool { !busy && (stage == .idle || stage == .unavailable) }

    private func clearTraffic() {
        clearExitObservation()
        failedChoices = nil
        monitorState = .waiting
        metrics = nil
    }

    func invalidate() {
        epoch = UUID()
        reading = nil
        clearTraffic()
        if !busy { stage = .checking; system = .unknown }
    }

    private func accept(_ value: VPNReport, query: VPNQuery, run: VPNRun) throws {
        guard backend.run == run, run.owner == backend.owner, value.query == query, value.snapshot == run.snapshot,
              value.elapsed.isFinite, (0...1e10).contains(value.elapsed) else { throw VPNFailure.ownership }
        let previous = last?.query.generation == run.generation ? last : nil
        if let health = value.health {
            guard health.follows(previous?.health) else { throw VPNFailure.ownership }
        } else if previous?.health != nil { throw VPNFailure.ownership }
        if let hits = value.hits {
            guard hits.count == 67, previous?.hits.map({ zip($0, hits).allSatisfy { $0 <= $1 } }) ?? true
            else { throw VPNFailure.ownership }
        } else if previous?.hits != nil { throw VPNFailure.ownership }
        if previous == nil || previous?.health?.revision != value.health?.revision ||
           previous?.health?.wakes != value.health?.wakes || previous?.health?.sleeps != value.health?.sleeps {
            clearExitObservation()
            failedChoices = nil
            monitorState = .waiting
        }
        if let result = exitResult, !(0..<120).contains(Date().timeIntervalSince(result.measured)) { exitResult = nil }
        var up: Double?, down: Double?
        if let last, last.query.generation == run.generation {
            guard last.snapshot == run.snapshot, last.query.owner == run.owner,
                  last.policy == value.policy, last.choices == value.choices else { throw VPNFailure.ownership }
            if let previous = last.dnsPackets {
                guard let dns = value.dnsPackets, dns.sent >= previous.sent, dns.received >= previous.received else {
                    throw VPNFailure.ownership
                }
            }
            let delta = value.elapsed - last.elapsed
            guard delta >= 0, value.up >= last.up, value.down >= last.down else { throw VPNFailure.ownership }
            if metrics != nil && delta >= 0.1 && delta <= 5 {
                up = Double(value.up - last.up) / delta
                down = Double(value.down - last.down) / delta
            }
        }
        if observations?.run != run { observations = SessionObservations(run: run) }
        #if DEBUG || NR_M3_CHECKS
        if trial?.matches(run.snapshot) == true {
            if let timing, timing.run == run {
                let elapsed = timing.start.duration(to: .now).components
                trial?.verified(Int(elapsed.seconds * 1000 + elapsed.attoseconds / 1_000_000_000_000_000))
                trialRun = run
                self.timing = nil
            }
            trial?.observe(value, previous: previous)
        }
        #endif
        observations?.record(value)
        last = value
        missed = 0
        runningSnapshot = run.snapshot
        metrics = VPNMetrics(policy: value.policy, choices: value.choices, dnsPackets: value.dnsPackets, memory: value.memory,
                             seconds: Int(value.elapsed), up: value.up, down: value.down,
                             uploadRate: up, downloadRate: down)
        system = .connected
        stage = .online
        problem = nil
    }

    func refresh() async {
        guard !busy, !settling, reading == nil else { return }
        let id = UUID(), current = epoch
        reading = id
        var queried: VPNRun?
        defer { if reading == id { reading = nil } }
        do {
            let phase = try await backend.inspect()
            guard current == epoch else { return }
            system = phase
            let run = backend.run
            if phase != .connected { missed = 0 }
            switch phase {
            case .absent, .disabled, .disconnected:
                clearTraffic()
                if let run {
                    // Includes provider death while the app was suspended.
                    stage = .checking
                    settling = true
                    defer { settling = false }
                    try await backend.finish(run)
                    guard current == epoch else { return }
                    #if DEBUG || NR_M3_CHECKS
                    if trial?.matches(run.snapshot) == true { trial?.interrupted() }
                    #endif
                    problem = .interrupted
                } else if problem == .ownership || problem == .unresponsive || problem == .cleanup {
                    problem = nil
                }
                runningSnapshot = nil
                last = nil
                switchFailure = nil
                stage = .idle
            case .connected:
                guard let run else { throw VPNFailure.ownership }
                queried = run
                let query = run.query()
                let value = try await backend.report(query)
                guard current == epoch else { return }
                try accept(value, query: query, run: run)
            case .reconnecting, .connecting, .disconnecting:
                clearTraffic()
                guard run != nil else { throw VPNFailure.ownership }
                stage = phase == .disconnecting ? .stopping : .reconnecting
            case .unavailable:
                clearTraffic()
                stage = .unavailable
            case .unknown, .invalid:
                throw VPNFailure.ownership
            }
        } catch {
            guard current == epoch else { return }
            clearTraffic()
            let reason = error as? VPNFailure ?? .ownership
            if let queried, queried == backend.run, queried == observations?.run {
                observations?.failed(reason)
            }
            missed = reason == .unresponsive ? missed + 1 : 0
            if reason == .unresponsive && missed < 3 {
                stage = .reconnecting
            } else {
                stage = .blocked
                problem = reason
                if problem == .ownership { system = .unknown }
            }
        }
    }

    func connect(token: UUID, snapshot: UUID, reconnect: Bool = false, automatic: ([Int], Int, ProfileStore)? = nil) async {
        guard reconnect ? canStop : canConnect else { return }
        let previous = backend.run
        let incumbents = runningSnapshot == snapshot ? metrics?.choices : nil
        begin(reconnect ? .reconnecting : .starting)
        let attempt = epoch
        let run = VPNRun(owner: backend.owner, generation: UUID(), snapshot: snapshot)
        #if DEBUG || NR_M3_CHECKS
        if trial?.matches(snapshot) == true, trial?.begin() == true {
            timing = (run, .now)
        }
        #endif
        let plan: ProfileStore.RoutingPlan?
        do {
            plan = try await backend.prepare(run, token: token, replacing: previous, incumbents: incumbents)
            try Task.checkCancellation()
            #if NR_STORE
            // Recheck after asynchronous selection, before stopping a live route.
            guard PurchaseAccess.shared.permitsStart else { throw VPNFailure.access }
            #endif
            if let (failures, revision, store) = automatic {
                guard let previous, let incumbents, let choices = plan?.choices,
                      choices.count == incumbents.count, failures.allSatisfy({ choices.indices.contains($0) && choices[$0] != incumbents[$0] }),
                      choices.indices.allSatisfy({ failures.contains($0) || choices[$0] == incumbents[$0] }) else {
                    throw VPNFailure.selection
                }
                guard let selected = try? await store.currentSummary(expected: token),
                      selected.snapshotID == snapshot, selected.policy.monitor == true else { throw VPNFailure.changed }
                let query = previous.query()
                let live = try await backend.report(query)
                guard live.query == query, live.snapshot == snapshot, live.choices == incumbents,
                      live.health?.revision == revision, live.health?.wakes == last?.health?.wakes,
                      live.health?.sleeps == last?.health?.sleeps else { throw VPNFailure.changed }
                guard try await store.profileDirectory()?.token == token else { throw VPNFailure.changed }
                try Task.checkCancellation()
            }
            guard backend.run == previous, epoch == attempt else { throw VPNFailure.changed }
            try Task.checkCancellation()
        } catch {
            let issue = error as? VPNFailure ?? .configuration
            if reconnect { switchFailure = issue } else { problem = issue }
            busy = false
            await refresh()
            return
        }
        defer { busy = false }
        // A SwiftUI monitor may be cancelled while stop is in flight. Once
        // committed, finish the transaction (including cleanup) independently.
        let transaction = Task { @MainActor in
            guard self.epoch == attempt, self.backend.run == previous else {
                self.stage = .checking
                return
            }
            await self.completeConnection(run, token: token, plan: plan, reconnect: reconnect, attempt: attempt)
        }
        await transaction.value
    }

    private func completeConnection(_ run: VPNRun, token: UUID, plan: ProfileStore.RoutingPlan?,
                                    reconnect: Bool, attempt: UUID) async {
        if reconnect {
            guard await disconnectCurrent() else { return }
            stage = .reconnecting
        }
        do {
            try await backend.start(run, token: token, plan: plan)
            let query = run.query()
            let report = try await backend.report(query)
            // An authorization sheet or app suspension can invalidate the
            // observation while startup is in flight. Leave the owned session
            // intact and require the next foreground poll to establish status.
            guard epoch == attempt else {
                system = .unknown
                stage = .checking
                return
            }
            try accept(report, query: query, run: run)
        } catch {
            let reason = error as? VPNFailure ?? .startup
            if backend.run == run {
                guard await disconnectCurrent() else { return }
            }
            problem = reason
            system = (try? await backend.inspect()) ?? .unknown
            let idle = [.absent, .disabled, .disconnected].contains(system)
            guard idle, backend.run == nil else {
                stage = .blocked
                problem = .ownership
                return
            }
            stage = reason == .ownership || reason == .cleanup ? .blocked : .idle
        }
    }

    func disconnect() async {
        guard canStop else { return }
        begin(.stopping)
        defer { busy = false }
        _ = await disconnectCurrent()
    }

    private func begin(_ next: Stage) {
        busy = true
        switchFailure = nil
        invalidate()
        stage = next
        missed = 0
        problem = nil
    }

    private func disconnectCurrent() async -> Bool {
        guard let run = backend.run else { stage = .blocked; problem = .ownership; return false }
        do {
            try await backend.stop(run)
            try await backend.finish(run)
            system = try await backend.inspect()
            guard [.disabled, .disconnected, .absent].contains(system) else { throw VPNFailure.cleanup }
            #if DEBUG || NR_M3_CHECKS
            if run == trialRun { trial?.stop(); trialRun = nil }
            #endif
            stage = .idle
            runningSnapshot = nil
            last = nil
            return true
        } catch {
            stage = .blocked
            system = .unknown
            problem = (error as? VPNFailure) == .ownership ? .ownership : .cleanup
            return false
        }
    }
}

// Export from an allowlist. Do not encode a profile, a VPN report, free-form
// errors, a query, timestamps, packet totals or group membership.
extension VPNController {
    func diagnostics(for snapshot: UUID) -> SessionDiagnostics? {
        guard let observations, observations.run.snapshot == snapshot else { return nil }
        return observations.summary(live: metrics != nil && backend.run == observations.run && stage == .online)
    }

    func diagnosticJSON(policy: RoutePolicy, snapshot: UUID) throws -> Data {
        struct Export: Encodable {
            let version = 3
            #if DEBUG || NR_M3_CHECKS
            var trial: StabilityTrial.Summary?
            #endif
            let phase: String
            let stage: String
            let failure: String?
            let switchFailure: String?
            let session: SessionDiagnostics?
            let saved: ActivePolicy
            let runtime: ActivePolicy?
            let sameSnapshot: Bool?
            let groupCount: Int
            let enabledSets: Int
            let conflictCount: Int?
            let port53Sent: Bool?
            let port53Received: Bool?
            let bidirectional: Bool?
            let publicExitVerified = false
        }
        let current = metrics
        let projection = Export(phase: system.rawValue, stage: stage.rawValue, failure: (problem ?? switchFailure)?.rawValue,
                            switchFailure: switchFailure?.rawValue, session: diagnostics(for: snapshot),
                            saved: policy.active, runtime: current?.policy,
                            sameSnapshot: current == nil ? nil : runningSnapshot == snapshot,
                            groupCount: policy.groups.count, enabledSets: policy.sets.filter(\.enabled).count,
                            conflictCount: policy.mode == .rule ? try? policy.conflicts().count : 0,
                            port53Sent: current?.dnsPackets.map { $0.sent > 0 },
                            port53Received: current?.dnsPackets.map { $0.received > 0 },
                            bidirectional: current.map { $0.up > 0 && $0.down > 0 })
        #if DEBUG || NR_M3_CHECKS
        var output = projection
        if trial?.matches(snapshot) == true { output.trial = trial?.summary }
        #else
        let output = projection
        #endif
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(output)
    }
}
