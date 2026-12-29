import Foundation
import NetworkExtension
import os

// Exercise real engine generations without a system interface. A cycle always
// includes a verified fresh start while the previous read callback is retained.
enum RecoveryStress {
    private enum Fault: Int, CaseIterable { case malformed, refused, pending, saturated }
    private enum Step: String, CaseIterable { case initialize, terminate, restart, verify }
    private enum Timeout: Error { case failureNotification, reply }
    private static func cycle(_ fault: Fault, packets: [NEPacket], mark: (Step) -> Void) throws -> UInt64 {
        let old = try PacketPump()
        defer { try? old.stop() }
        let failure = OSAllocatedUnfairLock(initialState: [ProbeError]())
        let notified = DispatchSemaphore(value: 0)
        var late: PacketPump.Deliver?
        try old.start(read: { late = $0 }, write: { _ in false }, failed: { error in
            failure.withLock { $0.append(error as? ProbeError ?? .engineFailure(1)) }
            notified.signal()
        })
        guard let deliver = late else { throw ProbeError.invalidFrame }
        mark(.initialize)
        switch fault {
        case .malformed:
            let invalid = NEPacket(data: packets[0].data, protocolFamily: sa_family_t(AF_INET6))
            deliver([packets[0], invalid])
        case .refused:
            deliver(packets)
        case .saturated:
            // A full first batch and deferred tail at the moment write fails.
            deliver(Array(repeating: packets, count: 16).flatMap { $0 })
        case .pending:
            // No replies. Stop must cancel a blocked receive, even on retry.
            try old.stop()
        }
        if fault != .pending {
            guard notified.wait(timeout: .now() + 5) == .success else { throw Timeout.failureNotification }
        }
        try old.stop()
        // The blocked output worker may have already drained one full
        // batch from Go before it waits on the Swift write lock. No third
        // batch fits and no failed write may appear in downlink totals.
        let allowed = fault == .refused ? [packets.count] : fault == .saturated ? [8, 16] : [0]
        let expected = old.counts[0]
        guard allowed.contains(expected), old.counts == [expected, 0], old.bytes.down == 0,
              old.bytes.port53Down == 0, old.bytes.port53Up == expected,
              old.bytes.up == packets.reduce(UInt64(0), { $0 + UInt64($1.data.count) }) * UInt64(expected / 2) else {
            print("mismatch \(fault) counts=\(old.counts) accepted53=\(old.bytes.port53Up)")
            fflush(nil)
            throw ProbeError.invalidFrame
        }
        mark(.terminate)
        let fresh = try PacketPump()
        mark(.restart)
        defer { try? fresh.stop() }
        var sent = false
        let drained = DispatchSemaphore(value: 0)
        var replies = [0, 0]
        try fresh.start(read: { callback in
            guard !sent else { return }
            sent = true
            deliver(packets)
            callback(packets)
        }, write: { batch in
            for packet in batch {
                let v4 = packet.protocolFamily == AF_INET
                let index = v4 ? 28 : 48
                let data = packet.data
                guard data.count > index + 12, data[index] == 0x42, data[index+1] == (v4 ? 4 : 6),
                      data[index+2] & 0x80 != 0, data.suffix(4) == Data([192,0,2,42]) else { return false }
                replies[v4 ? 0 : 1] += 1
                drained.signal()
            }
            return true
        }, failed: { _ in drained.signal() })
        // Retrying a stop on an invalidated handle must not stop its successor.
        try old.stop()
        for _ in packets where drained.wait(timeout: .now() + 5) != .success { throw Timeout.reply }
        try fresh.stop()
        guard replies == [1, 1], fresh.counts == [2, 2], fresh.bytes.port53Up == 2,
              fresh.bytes.port53Down == 2, old.counts == [expected, 0] else { throw ProbeError.invalidFrame }
        mark(.verify)
        let failures = failure.withLock { $0 }
        if fault == .pending {
            guard failures.isEmpty else { throw ProbeError.writeFailed }
        } else {
            guard failures.count == 1 else { throw ProbeError.writeFailed }
            switch (fault, failures[0]) {
            case (.malformed, .invalidFrame), (.refused, .writeFailed), (.saturated, .writeFailed): break
            default: throw ProbeError.writeFailed
            }
        }
        #if NR_STOP_TIMING
        return max(old.closeUS, fresh.closeUS)
        #else
        return 0
        #endif
    }

    static func run(_ count: Int) throws {
        let packets = try OfflineCheck.queries()
        let start = DispatchTime.now().uptimeNanoseconds
        // Touch every timing page before the first sample. Growing five
        // arrays during a run would add 400,000 bytes per 10,000 cycles.
        var durations = Array(repeating: UInt64.max, count: count)
        var steps = Dictionary(uniqueKeysWithValues: Step.allCases.map { ($0, Array(repeating: UInt64.max, count: count)) })
        var slowCloses = 0, stalledCloses = 0
        var maxClose: UInt64 = 0
        for index in 0..<count {
            let before = DispatchTime.now().uptimeNanoseconds
            let fault = Fault.allCases[index % Fault.allCases.count]
            var previous = before
            var stage = Step.initialize
            do {
                let close = try autoreleasepool {
                    try cycle(fault, packets: packets) { step in
                        let mark = DispatchTime.now().uptimeNanoseconds
                        let elapsed = (mark - previous) / 1000
                        steps[step]![index] = elapsed
                        previous = mark
                        switch step {
                        case .initialize: stage = .terminate
                        case .terminate: stage = .restart
                        case .restart, .verify: stage = .verify
                        }
                    }
                }
                maxClose = max(maxClose, close)
                if close >= 100_000 { slowCloses += 1 }
                if close >= 500_000 { stalledCloses += 1 }
            } catch {
                let elapsed = (DispatchTime.now().uptimeNanoseconds - previous) / 1000
                // Never print arbitrary engine errors or configuration payloads.
                let reason = (error as? Timeout).map { String(describing: $0) } ?? "check"
                print("recovery failed at cycle \(index+1) case=\(fault) stage=\(stage.rawValue) us=\(elapsed) reason=\(reason)")
                fflush(nil)
                exit(1)
            }
            let now = DispatchTime.now().uptimeNanoseconds
            durations[index] = (now - before) / 1000
            #if NR_RELEASE_PROBE
            if index + 1 == max(1, count / 10) {
                try ReleaseProbe.sample("warm", at: index + 1, collect: true)
            }
            #endif
            if (index + 1).isMultiple(of: 25) || index + 1 == count {
                guard let m = MemorySample.current() else { throw ProbeError.invalidFrame }
                print("recovery \(index+1) \((now-start)/1000000) \(m.footprint) \(m.resident) \(m.peakResident)")
                fflush(nil)
            }
        }
        #if NR_RELEASE_PROBE
        try ReleaseProbe.sample("stopped", at: count)
        Thread.sleep(forTimeInterval: 2)
        try ReleaseProbe.sample("idle", at: count)
        try ReleaseProbe.sample("collected", at: count, collect: true)
        #endif
        for step in Step.allCases {
            guard let times = steps[step]?.sorted(), times.count == count else { throw ProbeError.invalidFrame }
            let p95 = times[(count * 95 - 1) / 100]
            let p99 = times[(count * 99 - 1) / 100]
            let slow = times.count - (times.firstIndex { $0 >= 100_000 } ?? count)
            let stalled = times.count - (times.firstIndex { $0 >= 500_000 } ?? count)
            print("timing \(step.rawValue) p95us=\(p95) maxus=\(times[count-1]) p99us=\(p99) ge100ms=\(slow) ge500ms=\(stalled)")
        }
        #if NR_STOP_TIMING
        print("close maxus=\(maxClose) ge100ms=\(slowCloses) ge500ms=\(stalledCloses)")
        #endif
        durations.sort()
        let p95 = durations[(count * 95 - 1) / 100]
        print("recovery passed cycles=\(count) replies=\(count*2) p95us=\(p95) maxus=\(durations[count-1])")
    }
}
