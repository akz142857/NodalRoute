import Foundation

// Only this projection is exported. No identity, absolute time, raw samples,
// traffic totals or error descriptions leave the controller.
struct SessionDiagnostics: Encodable, Equatable {
    struct Memory: Encodable, Equatable {
        let samples: Int
        let lastFootprintMiB: Double
        let maxFootprintMiB: Double
        let peakResidentMiB: Double
        let medianChangeMiB: Double?
    }

    struct Provider: Encodable, Equatable {
        let engineMS, settingsMS, memorySamples, samplingGaps: Int
        let maxFootprintMiB: Double
        let sleeps, wakes, wifiToCell, cellToWiFi, resumed, interruptions: Int
        let ipv6Sent, ipv6Received: Bool

        init(_ h: TunnelHealth) {
            engineMS = h.engineMS
            settingsMS = h.settingsMS
            memorySamples = h.samples
            samplingGaps = h.gaps
            maxFootprintMiB = (Double(h.highWater) / 1048576 * 10).rounded() / 10
            sleeps = h.sleeps
            wakes = h.wakes
            wifiToCell = h.wifiToCell
            cellToWiFi = h.cellToWifi
            resumed = h.resumed
            interruptions = h.interruptions
            ipv6Sent = h.v6Sent > 0
            ipv6Received = h.v6Received > 0
        }
    }

    let provider: Provider?
    let live: Bool
    let acceptedReports: Int
    let unansweredQueries: Int
    let rejectedReports: Int
    let resumedReporting: Int
    let observationGaps: Int
    let memory: Memory?
}

// One generation in memory, retained after disconnect for a same-snapshot
// support report. This is deliberately not Codable or persisted.
struct SessionObservations {
    let run: VPNRun
    private var provider: SessionDiagnostics.Provider?
    private var accepted = 0
    private var unanswered = 0
    private var rejected = 0
    private var resumed = 0
    private var awaitingRecovery = false
    private var gaps = 0
    private var lastElapsed: Double?

    private var samples = 0
    private var maxFootprint: UInt64 = 0
    private var peakResident: UInt64 = 0
    private var lastFootprint: UInt64 = 0
    private var first = [UInt64]()
    private var recent = [UInt64]()
    private var lastPoint: Double?
    private static let window = 7

    init(run: VPNRun) { self.run = run }

    mutating func failed(_ reason: VPNFailure) {
        switch reason {
        case .unresponsive: unanswered += 1
        case .ownership: rejected += 1
        default: return
        }
        awaitingRecovery = true
    }

    mutating func record(_ report: VPNReport) {
        provider = report.health.map(SessionDiagnostics.Provider.init)
        accepted += 1
        if awaitingRecovery { resumed += 1; awaitingRecovery = false }
        if let lastElapsed, report.elapsed - lastElapsed > 5 { gaps += 1 }
        lastElapsed = report.elapsed
        guard let memory = report.memory else { return }
        samples += 1
        lastFootprint = memory.footprint
        maxFootprint = max(maxFootprint, memory.footprint)
        peakResident = max(peakResident, memory.peakResident)
        // Ignore startup for the comparison. Sample at most every five
        // seconds and require two non-overlapping sets of seven points.
        guard report.elapsed >= 60, report.elapsed - (lastPoint ?? 0) >= 5 else { return }
        lastPoint = report.elapsed
        if first.count < Self.window { first.append(memory.footprint) }
        else {
            if recent.count == Self.window { recent.removeFirst() }
            recent.append(memory.footprint)
        }
    }

    func summary(live: Bool) -> SessionDiagnostics {
        func mib(_ bytes: Double) -> Double { (bytes * 10 / 1048576).rounded() / 10 }
        var delta: Double?
        if recent.count == Self.window {
            let mid = Self.window / 2
            delta = mib(Double(recent.sorted()[mid]) - Double(first.sorted()[mid]))
        }
        let memory = samples == 0 ? nil : SessionDiagnostics.Memory(
            samples: samples, lastFootprintMiB: mib(Double(lastFootprint)),
            maxFootprintMiB: mib(Double(maxFootprint)), peakResidentMiB: mib(Double(peakResident)),
            medianChangeMiB: delta)
        return SessionDiagnostics(provider: provider, live: live, acceptedReports: accepted, unansweredQueries: unanswered,
                                  rejectedReports: rejected, resumedReporting: resumed,
                                  observationGaps: gaps, memory: memory)
    }
}
