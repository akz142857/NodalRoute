import Foundation

// No identifiers, interface names, addresses or payloads cross this boundary.
// Traffic growth is evidence of activity, never an assertion about a public exit.
struct TunnelHealth: Codable, Sendable, Equatable {
    var engineMS = 0
    var settingsMS = 0
    var samples = 0
    var highWater: UInt64 = 0
    var gaps = 0
    var sleeps = 0
    var wakes = 0
    var wifiToCell = 0
    var cellToWifi = 0
    var resumed = 0
    var interruptions = 0
    var revision = 0
    var v6Sent: UInt64 = 0
    var v6Received: UInt64 = 0

    func follows(_ previous: Self?) -> Bool {
        let values = [samples, gaps, sleeps, wakes, wifiToCell, cellToWifi, resumed, interruptions, revision]
        guard engineMS >= 0, settingsMS >= 0, values.allSatisfy({ (0...Int(Int32.max)).contains($0) }),
              resumed <= revision, wifiToCell + cellToWifi <= revision, gaps <= samples,
              samples == 0 || highWater > 0 else { return false }
        guard let p = previous else { return true }
        return engineMS == p.engineMS && settingsMS == p.settingsMS && highWater >= p.highWater &&
            v6Sent >= p.v6Sent && v6Received >= p.v6Received &&
            zip(values, [p.samples, p.gaps, p.sleeps, p.wakes, p.wifiToCell, p.cellToWifi,
                         p.resumed, p.interruptions, p.revision]).allSatisfy { $0 >= $1 }
    }
}

// Confined to the provider lifecycle queue. Require a stable, unambiguous
// link and fresh two-way traffic after the transition. No automatic redial.
struct TunnelObserver {
    private var path = Handoff()
    private var confirmed: Handoff.Link?
    private var baseline: (up: UInt64, down: UInt64)?
    private var sampled: ContinuousClock.Instant?
    private(set) var health: TunnelHealth

    init(engineMS: Int, settingsMS: Int) {
        health = TunnelHealth(engineMS: engineMS, settingsMS: settingsMS)
    }

    mutating func observe(online: Bool, wifi: Bool, cellular: Bool, up: UInt64, down: UInt64) {
        let prior = path.link
        path.observe(online: online, wifi: wifi, cellular: cellular)
        guard prior != path.link else { return }
        health.revision += 1
        if path.link == .unknown {
            health.interruptions += 1
            baseline = nil
        } else {
            baseline = (up, down)
        }
    }

    mutating func traffic(up: UInt64, down: UInt64, v6Up: UInt64, v6Down: UInt64,
                          now: ContinuousClock.Instant = .now) {
        health.v6Sent = v6Up
        health.v6Received = v6Down
        guard path.link != .unknown, path.stable(path.link, after: 0, at: now),
              let baseline, up > baseline.up, down > baseline.down else { return }
        if confirmed == .wifi && path.link == .cellular { health.wifiToCell += 1 }
        if confirmed == .cellular && path.link == .wifi { health.cellToWifi += 1 }
        if confirmed != nil { health.resumed += 1 }
        confirmed = path.link
        self.baseline = nil
    }

    mutating func sample(_ memory: MemorySample?, now: ContinuousClock.Instant = .now) {
        guard let memory else { return }
        if let sampled, now - sampled > .seconds(45) { health.gaps += 1 }
        sampled = now
        health.samples += 1
        health.highWater = max(health.highWater, memory.footprint)
    }

    mutating func sleep() { health.sleeps += 1 }
    mutating func wake() { health.wakes += 1 }
}
