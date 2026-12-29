import Foundation

// No preference writes or sockets. Also used in disposable UI builds only.
@MainActor
final class SimulatedVPN: VPNBackend {
    let owner = UUID()
    var run: VPNRun?
    var phase = ConnectionState.Phase.absent
    var prior = ConnectionState.Phase.absent
    var starts = 0
    var stops = 0
    var failure: VPNFailure?
    var ready = false
    var resetUpload = false
    var elapsed = 0
    var health: TunnelHealth?
    var memory: MemorySample?
    var stale = false
    var pause = false
    var waiting: CheckedContinuation<Void, Never>?

    func inspect() async throws -> ConnectionState.Phase { phase }

    var choices: [Int]?
    var prepared: ProfileStore.RoutingPlan?
    var preparationFailure: VPNFailure?
    var takeoverDuringStart = false
    var pauseStop = false
    func prepare(_ run: VPNRun, token: UUID, replacing: VPNRun?, incumbents: [Int]?) async throws -> ProfileStore.RoutingPlan? {
        if let preparationFailure { throw preparationFailure }
        return prepared
    }

    func start(_ next: VPNRun, token: UUID, plan: ProfileStore.RoutingPlan?) async throws {
        precondition(next.owner == owner && run == nil)
        try Task.checkCancellation()
        if takeoverDuringStart {
            phase = .connected
            throw VPNFailure.startup
        }
        if let plan { choices = plan.choices }
        starts += 1
        prior = phase
        run = next
        ready = false
        elapsed = 0
        phase = .disconnected
        if let failure { throw failure }
        phase = .connected
    }

    func report(_ query: VPNQuery) async throws -> VPNReport {
        guard let run, phase == .connected else { throw VPNFailure.unresponsive }
        if failure == .unresponsive { throw VPNFailure.unresponsive }
        elapsed += 1
        let report = VPNReport(query: stale ? run.query() : query, snapshot: run.snapshot,
                               elapsed: Double(elapsed), up: resetUpload ? 0 : UInt64(elapsed * 12400), down: UInt64(elapsed * 250000), choices: choices, memory: memory, health: health)
        ready = true
        if pause { await withCheckedContinuation { waiting = $0 } }
        return report
    }

    func stop(_ expected: VPNRun) async throws {
        guard run == expected, failure != .cleanup else { throw VPNFailure.cleanup }
        stops += 1
        if pauseStop {
            await withCheckedContinuation { waiting = $0 }
            try Task.checkCancellation()
        }
        phase = .disconnected
    }

    func finish(_ expected: VPNRun) async throws {
        guard run == expected, phase == .disconnected else { throw VPNFailure.cleanup }
        if !ready { phase = prior }
        run = nil
    }
}

@MainActor
func checkVPN() async {
    for prior in VPNPrior.allCases {
        precondition(prior.recovery(wrote: false, ready: false, enabled: true) == .keep)
        precondition(prior.recovery(wrote: true, ready: true, enabled: true) == .keep)
        precondition(prior.recovery(wrote: true, ready: false, enabled: false) == .keep)
    }
    precondition(VPNPrior.absent.recovery(wrote: true, ready: false, enabled: true) == .remove)
    precondition(VPNPrior.disabled.recovery(wrote: true, ready: false, enabled: true) == .disable)
    precondition(VPNPrior.enabled.recovery(wrote: true, ready: false, enabled: true) == .keep)
    let backend = SimulatedVPN()
    let service = VPNController(backend: backend)
    let token = UUID(), snapshot = UUID()
    await service.refresh()
    precondition(service.canConnect && service.metrics == nil)
    for prior in [ConnectionState.Phase.absent, .disabled, .disconnected] {
        for failure in [VPNFailure.authorization, .delivery, .startup, .changed, .configuration, .selection, .receipt, .timeout] {
            backend.phase = prior
            backend.failure = failure
            await service.connect(token: token, snapshot: snapshot)
            precondition(service.canConnect && service.problem == failure && backend.phase == prior)
            precondition(backend.run == nil && service.metrics == nil)
        }
    }
    backend.failure = nil
    await service.connect(token: token, snapshot: snapshot)
    let privateGroup = RouteGroup(name: "hiddenGroup", members: [0])
    let policy = RoutePolicy(mode: .rule, rules: [MobileRule(value: "sensitive.test")],
                             groups: [privateGroup], sets: [MobileRuleSet(name: "privateSet",
                                 address: "https://secret.test/?access=token", rules: [MobileRule(value: "hidden.test")])])
    let export = try! service.diagnosticJSON(policy: policy, snapshot: snapshot)
    let json = String(decoding: export, as: UTF8.self)
    for secret in ["hiddenGroup", "sensitive.test", "privateSet", "hidden.test", "secret.test", "token",
                   snapshot.uuidString, backend.owner.uuidString, privateGroup.id.uuidString, "250000"] {
        precondition(!json.contains(secret))
    }
    let fields = try! JSONSerialization.jsonObject(with: export) as! [String: Any]
    precondition(fields["bidirectional"] as? Bool == true && fields["publicExitVerified"] as? Bool == false)
    let first = backend.run!
    precondition(service.stage == .online && service.metrics?.uploadRate == nil)
    await service.connect(token: token, snapshot: snapshot)
    precondition(backend.run == first)
    await service.refresh()
    precondition(service.metrics?.downloadRate == 250000 && service.metrics?.seconds == 2)
    let priorStops = backend.stops
    backend.preparationFailure = .selection
    await service.connect(token: token, snapshot: snapshot, reconnect: true)
    precondition(service.stage == .online && backend.run == first && backend.stops == priorStops)
    precondition(service.switchFailure == .selection)
    backend.preparationFailure = nil
    backend.phase = .reconnecting
    await service.refresh()
    precondition(service.stage == .reconnecting && service.metrics == nil)
    backend.phase = .connected
    await service.refresh()
    precondition(service.canStop && service.metrics?.downloadRate == nil)
    backend.pause = true
    let delayed = Task { await service.refresh() }
    while backend.waiting == nil { await Task.yield() }
    backend.pause = false
    await service.connect(token: token, snapshot: snapshot, reconnect: true)
    precondition(backend.run != first && service.stage == .online)
    backend.waiting?.resume()
    await delayed.value
    precondition(service.metrics?.seconds == 1 && service.metrics?.uploadRate == nil)
    backend.stale = true
    await service.refresh()
    precondition(service.stage == .blocked && service.problem == .ownership && service.metrics == nil)
    backend.stale = false
    await service.refresh()
    backend.failure = .unresponsive
    for _ in 0..<3 { await service.refresh() }
    precondition(service.problem == .unresponsive && service.metrics == nil && service.canStop)
    backend.failure = nil
    let restored = VPNController(backend: backend)
    await restored.refresh()
    precondition(restored.stage == .online && restored.runningSnapshot == snapshot)
    let starts = backend.starts
    backend.phase = .disconnected
    await restored.refresh()
    precondition(restored.problem == .interrupted && restored.metrics == nil && restored.canConnect)
    await restored.refresh()
    precondition(backend.starts == starts)
    await restored.connect(token: token, snapshot: snapshot)
    backend.failure = .cleanup
    await restored.connect(token: token, snapshot: snapshot, reconnect: true)
    precondition(restored.problem == .cleanup && backend.starts == starts + 1)
    backend.failure = nil
    await restored.disconnect()
    precondition(restored.stage == .idle && backend.run == nil && restored.problem == nil)
    backend.phase = .connected
    await restored.refresh()
    precondition(!restored.canStop && !restored.canConnect && restored.problem == .ownership)
    let race = SimulatedVPN()
    let handler = VPNController(backend: race)
    await handler.refresh()
    race.takeoverDuringStart = true
    await handler.connect(token: token, snapshot: snapshot)
    precondition(handler.stage == .blocked && handler.problem == .ownership && !handler.canConnect && !handler.canStop)
    race.takeoverDuringStart = false
    race.phase = .disconnected
    await handler.refresh()
    await handler.connect(token: token, snapshot: snapshot)
    race.pauseStop = true
    let switching = Task { await handler.connect(token: token, snapshot: snapshot, reconnect: true) }
    while race.waiting == nil { await Task.yield() }
    switching.cancel()
    race.waiting?.resume()
    await switching.value
    precondition(handler.stage == .online && race.stops == 1 && race.starts == 2 && !handler.busy)
    race.pauseStop = false
    await handler.disconnect()
    await checkTransientFaults()
    await checkSessionDiagnostics()
    await stressVPNRecovery()
    #if NR_M3_CHECKS
    try! await checkDeviceTrial()
    #endif
    print("VPN receipt gate, compensation, reconnect, counters, stale replies, extension death and retry passed")
}

@MainActor
private func checkTransientFaults() async {
    let backend = SimulatedVPN()
    let service = VPNController(backend: backend)
    let token = UUID(), snapshot = UUID()
    await service.refresh()
    await service.connect(token: token, snapshot: snapshot)
    backend.elapsed = 90
    await service.refresh()
    backend.failure = .unresponsive
    await service.refresh()
    precondition(service.stage == .reconnecting && service.metrics == nil)
    backend.failure = nil
    backend.elapsed = 5
    await service.refresh()
    guard service.problem == .ownership, service.metrics == nil, !service.canStop else {
        print("FAILED: regressed counters accepted after a missing report in the same generation")
        exit(1)
    }
    backend.elapsed = 100
    await service.refresh()
    precondition(service.stage == .online && service.metrics?.uploadRate == nil)
    backend.failure = .unresponsive
    for _ in 0..<2 { await service.refresh() }
    backend.phase = .reconnecting
    await service.refresh()
    backend.phase = .connected
    await service.refresh()
    precondition(service.stage == .reconnecting && service.problem == nil)
    backend.failure = nil
    await service.refresh()
    precondition(service.metrics?.seconds == 102 && service.metrics?.downloadRate == nil)
    let evidence = service.diagnostics(for: snapshot)!
    precondition(evidence.live && evidence.rejectedReports == 1 && evidence.unansweredQueries == 4)
    precondition(evidence.resumedReporting == 2 && evidence.observationGaps == 2)
    service.invalidate()
    backend.resetUpload = true
    await service.refresh()
    precondition(service.problem == .ownership && service.metrics == nil)
    backend.resetUpload = false
    await service.refresh()
    precondition(service.metrics?.seconds == 104 && service.metrics?.uploadRate == nil)
    await service.disconnect()

    // An old first report cannot establish live status after suspension.
    backend.pause = true
    let connecting = Task { await service.connect(token: token, snapshot: snapshot) }
    while backend.waiting == nil { await Task.yield() }
    service.invalidate()
    backend.pause = false
    backend.waiting?.resume()
    await connecting.value
    precondition(service.metrics == nil && service.stage == .checking && backend.run != nil)
    await service.refresh()
    precondition(service.metrics?.seconds == 2 && service.metrics?.uploadRate == nil)
    await service.disconnect()
}

@MainActor
private func checkSessionDiagnostics() async {
    let backend = SimulatedVPN()
    let service = VPNController(backend: backend)
    let token = UUID(), snapshot = UUID()
    let unit = UInt64(1048576)
    func usage(_ mib: UInt64) -> MemorySample {
        MemorySample(footprint: mib * unit, resident: 15 * unit, peakResident: 41 * unit)
    }
    backend.memory = usage(9)
    await service.refresh()
    await service.connect(token: token, snapshot: snapshot)
    for i in 0..<14 {
        backend.elapsed = 59 + i * 5
        backend.memory = usage(i == 3 ? 22 : i < 7 ? 10 : 12)
        await service.refresh()
        if i < 13 { precondition(service.diagnostics(for: snapshot)?.memory?.medianChangeMiB == nil) }
    }
    let brief = service.diagnostics(for: snapshot)!
    precondition(brief.memory?.medianChangeMiB == 2 && brief.memory?.samples == 15)
    precondition(brief.memory?.maxFootprintMiB == 22 && brief.memory?.peakResidentMiB == 41)
    backend.stale = true
    backend.memory = usage(300)
    await service.refresh()
    precondition(service.diagnostics(for: snapshot)?.memory == brief.memory)
    backend.stale = false
    backend.memory = usage(8)
    for _ in 0..<40 { await service.refresh() }
    precondition(service.diagnostics(for: snapshot)?.memory?.medianChangeMiB == -2)
    backend.phase = .disconnected
    await service.refresh()
    precondition(service.metrics == nil && service.problem == .interrupted)
    precondition(service.diagnostics(for: UUID()) == nil)
    let file = try! service.diagnosticJSON(policy: RoutePolicy(), snapshot: snapshot)
    let json = try! JSONSerialization.jsonObject(with: file) as! [String: Any]
    let info = json["session"] as! [String: Any]
    let usageFields = info["memory"] as! [String: Any]
    precondition(json["version"] as? Int == 3 && info["live"] as? Bool == false)
    precondition(json["runtime"] == nil && json["bidirectional"] == nil)
    precondition(Set(info.keys) == ["live", "acceptedReports", "unansweredQueries", "rejectedReports",
                                   "resumedReporting", "observationGaps", "memory"])
    precondition(Set(usageFields.keys) == ["samples", "lastFootprintMiB", "maxFootprintMiB",
                                          "peakResidentMiB", "medianChangeMiB"])
    precondition(usageFields["medianChangeMiB"] as? Double == -2)
    precondition(!String(decoding: file, as: UTF8.self).contains(snapshot.uuidString))
    backend.memory = nil
    await service.connect(token: token, snapshot: snapshot)
    precondition(service.diagnostics(for: snapshot)?.acceptedReports == 1)
    precondition(service.diagnostics(for: snapshot)?.memory == nil)
    await service.disconnect()
}

@MainActor
private func stressVPNRecovery() async {
    let backend = SimulatedVPN()
    let service = VPNController(backend: backend)
    let token = UUID(), snapshot = UUID()
    await service.refresh()
    for i in 0..<500 {
        backend.failure = .receipt
        await service.connect(token: token, snapshot: snapshot)
        precondition(service.problem == .receipt && service.canConnect && backend.run == nil)
        backend.failure = nil
        await service.connect(token: token, snapshot: snapshot)
        let run = backend.run!
        let starts = backend.starts
        backend.failure = .unresponsive
        for _ in 0..<3 { await service.refresh() }
        precondition(service.problem == .unresponsive && service.metrics == nil)
        backend.failure = nil
        await service.refresh()
        precondition(service.metrics?.downloadRate == nil && service.stage == .online)
        backend.preparationFailure = .selection
        let stops = backend.stops
        await service.connect(token: token, snapshot: snapshot, reconnect: true)
        precondition(backend.run == run && backend.stops == stops && service.switchFailure == .selection)
        backend.preparationFailure = nil
        if i.isMultiple(of: 2) {
            backend.phase = .disconnected
            await service.refresh()
            precondition(service.problem == .interrupted && service.switchFailure == nil)
        } else {
            backend.failure = .cleanup
            await service.disconnect()
            precondition(!service.canConnect && service.problem == .cleanup && backend.run == run)
            backend.failure = nil
            await service.disconnect()
        }
        precondition(service.canConnect && service.runningSnapshot == nil && service.metrics == nil)
        precondition(backend.starts == starts && backend.run == nil)
    }
    print("500 simulated recovery cycles, monotonic reports across gaps and redacted diagnostics passed")
}

#if NR_M3_CHECKS
@MainActor
private func checkDeviceTrial() async throws {
    let backend = SimulatedVPN()
    let snapshot = UUID(), token = UUID()
    let suite = "nr.tests." + UUID().uuidString
    let defaults = UserDefaults(suiteName: suite)!
    defer { defaults.removePersistentDomain(forName: suite) }
    let service = VPNController(backend: backend)
    service.loadTrial(defaults)
    await service.refresh()
    service.setTrial(snapshot: snapshot)
    for i in 0..<30 {
        backend.failure = i == 8 ? .receipt : nil
        await service.connect(token: token, snapshot: snapshot)
        if backend.failure != nil {
            precondition(service.stage == .idle && backend.run == nil)
        } else {
            precondition(service.stage == .online)
            await service.disconnect()
        }
    }
    let reloaded = VPNController(backend: backend)
    reloaded.loadTrial(defaults)
    let summary = reloaded.trial!.summary
    precondition(summary.attempts == 30 && summary.verified == 29 && summary.stopped == 29 && summary.p95MS != nil)
    let scoped = try reloaded.diagnosticJSON(policy: RoutePolicy(), snapshot: snapshot)
    let out = String(decoding: scoped, as: UTF8.self)
    precondition(out.contains("attempts") && !out.contains(snapshot.uuidString) && !out.contains("durations"))
    let other = try reloaded.diagnosticJSON(policy: RoutePolicy(), snapshot: UUID())
    precondition(!String(decoding: other, as: UTF8.self).contains("attempts"))
    reloaded.setTrial(snapshot: nil)
    let clean = VPNController(backend: backend)
    clean.loadTrial(defaults)
    precondition(clean.trial == nil)

    var observer = TunnelObserver(engineMS: 5, settingsMS: 8)
    let memory = MemorySample(footprint: 42, resident: 100, peakResident: 112)
    let initial = ContinuousClock.now
    observer.sample(memory, now: initial)
    observer.sample(memory, now: initial.advanced(by: .seconds(90)))
    observer.sleep()
    observer.wake()
    observer.observe(online: true, wifi: true, cellular: true, up: 0, down: 0)
    precondition(observer.health.revision == 0)
    for i in 0...20 {
        let wifi = i.isMultiple(of: 2)
        observer.observe(online: false, wifi: false, cellular: false, up: 0, down: 0)
        observer.observe(online: true, wifi: wifi, cellular: !wifi, up: 1, down: 1)
        let future = ContinuousClock.now.advanced(by: .seconds(2))
        observer.traffic(up: 2, down: 1, v6Up: 0, v6Down: 0, now: future)
        precondition(observer.health.resumed == max(i-1, 0))
        for _ in 0..<2 { observer.traffic(up: 2, down: 2, v6Up: 0, v6Down: 0, now: future) }
    }
    let h = observer.health
    precondition(h.cellToWifi == 10 && h.wifiToCell == 10 && h.resumed == 20 && h.interruptions == 20)
    precondition(h.sleeps == 1 && h.wakes == 1 && h.gaps == 1 && h.samples == 2 && h.highWater == 42)
    let run = VPNRun(owner: UUID(), generation: UUID(), snapshot: snapshot)
    var trial = StabilityTrial(snapshot: snapshot)
    for t in 1...30 {
        precondition(trial.begin())
        trial.verified(t*100)
    }
    precondition(!trial.begin() && trial.summary.p95MS == 2900)
    let before = VPNReport(query: run.query(), snapshot: snapshot, elapsed: 28800, up: 10, down: 12,
                           dnsPackets: DNSPackets(sent: 1, received: 1), health: h)
    var afterHealth = h
    afterHealth.v6Sent = 1
    afterHealth.v6Received = 1
    let after = VPNReport(query: run.query(), snapshot: snapshot, elapsed: 28801, up: 20, down: 22,
                          dnsPackets: DNSPackets(sent: 2, received: 2), health: afterHealth)
    for i in 0...6 {
        for _ in 0...1 {
            trial.observe(after, previous: before, now: Date(timeIntervalSince1970: Double(i * 86400)))
        }
    }
    precondition(trial.summary.activeDays == 7 && trial.summary.longestSeconds >= 28800)
    trial.observe(after, previous: before, now: Date(timeIntervalSince1970: 9 * 86400))
    precondition(trial.summary.activeDays == 1)
    for bad in ["https://host.test", "host.test/a", "user@host.test", "127.0.0.1", "x..test", "x.test:80"] {
        precondition((try? ExitChallenge(domain: bad)) == nil)
    }
    let check = try ExitChallenge(domain: "unit.invalid")
    let answer = Data(check.nonce.utf8)
    let evidence = try check.confirm(answer, before: before, after: after)
    precondition(evidence.ipv6 && evidence.dns)
    var changed = after
    changed.health?.revision += 1
    precondition((try? check.confirm(answer, before: before, after: changed)) == nil)
    precondition((try? check.confirm(Data(), before: before, after: after)) == nil)
    precondition((try? check.confirm(answer, before: after, after: after)) == nil)

    backend.health = h
    await service.connect(token: token, snapshot: snapshot)
    let report = service.diagnostics(for: snapshot)!
    precondition(report.provider?.cellToWiFi == 10)
    backend.health?.wakes = 0
    await service.refresh()
    precondition(service.problem == .ownership && !service.canStop)
    backend.health = h
    await service.refresh()
    await service.disconnect()
    print("Trial persistence, scope, 30 attempts, 20 path changes, sleep, UTC streak and challenge guards passed (simulated)")
}
#endif
