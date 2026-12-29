#if NR_RELEASE_PROBE
import Foundation
import os

// Built only for macOS recovery diagnostics. Counters do not retain the
// objects being measured. Memory domains overlap and must not be added.
enum ReleaseProbe {
    enum Kind: Sendable { case pump, channel }
    private static let counts = OSAllocatedUnfairLock(initialState: [Kind: Int]())

    final class Marker: Sendable {
        let kind: Kind
        init(_ kind: Kind) {
            self.kind = kind
            counts.withLock { $0[kind, default: 0] += 1 }
        }
        deinit { counts.withLock { $0[kind, default: 0] -= 1 } }
    }

    static func sample(_ phase: String, at cycle: Int, collect: Bool = false) throws {
        var go = [UInt64](repeating: 0, count: 8)
        guard NRInspectHeap(&go, 8, collect ? 1 : 0) == 0 else { throw ProbeError.invalidFrame }
        let (pumps, channels) = counts.withLock { ($0[.pump, default: 0], $0[.channel, default: 0]) }
        var zone = malloc_statistics_t()
        malloc_zone_statistics(nil, &zone)
        guard let m = MemorySample.current() else { throw ProbeError.invalidFrame }
        let values = [UInt64(cycle), m.footprint, m.resident, UInt64(zone.size_in_use),
                      UInt64(pumps), UInt64(channels)] + go
        print("release \(phase) " + values.map(String.init).joined(separator: " "))
        fflush(nil)
        if phase == "collected", pumps != 0 || channels != 0 { throw ProbeError.invalidFrame }
    }
}
#endif
