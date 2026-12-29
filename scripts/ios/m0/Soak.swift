import Foundation
import NetworkExtension
import os

// Standalone macOS or simulator process. Same pump, memory TUN and packet ABI as Packet Tunnel. This fixture
// uses the isolated DNS responder. It never installs routes or opens a VPN.
@main
enum Soak {
    static func main() {
        do { try run() }
        catch {
            print("offline fixture failed")
            fflush(nil)
            exit(1)
        }
    }

    private static func run() throws {
        let args = Array(CommandLine.arguments.dropFirst())
        if args.first == "recover", args.count == 2, let cycles = Int(args[1]), (1...50000).contains(cycles) {
            try RecoveryStress.run(cycles)
            return
        }
        guard (1...2).contains(args.count), let seconds = Int(args[0]), (1...86400).contains(seconds),
              let delay = Int(args.count == 2 ? args[1] : "100"), (1...1000).contains(delay) else {
            throw ProbeError.invalidFrame
        }
        print("workload batch=8 delayMS=\(delay)")
        let requests = Array(repeating: try OfflineCheck.queries(), count: 4).flatMap { $0 }
        let pump = try PacketPump()
        let input = OSAllocatedUnfairLock<PacketPump.Deliver?>(initialState: nil)
        let ready = DispatchSemaphore(value: 0), drained = DispatchSemaphore(value: 0)
        let failed = OSAllocatedUnfairLock(initialState: false)
        var received = [0, 0]
        try pump.start(read: { callback in
            input.withLock { $0 = callback }
            ready.signal()
        }, write: { batch in
            for packet in batch {
                let v4 = packet.protocolFamily == AF_INET
                let pos = v4 ? 28 : 48
                let data = packet.data
                guard data.count > pos + 12, data[pos] == 0x42, data[pos+1] == (v4 ? 4 : 6),
                      data[pos+2] & 0x80 != 0, data.suffix(4) == Data([192,0,2,42]) else { return false }
                received[v4 ? 0 : 1] += 1
                drained.signal()
            }
            return true
        }, failed: { _ in
            failed.withLock { $0 = true }
            ready.signal()
            drained.signal()
        })
        defer { try? pump.stop() }
        let start = DispatchTime.now().uptimeNanoseconds
        func elapsed() -> Double { Double(DispatchTime.now().uptimeNanoseconds - start) / 1e9 }
        #if NR_FLOW_TIMING
        let phases = ["ready", "input", "submit", "reply", "lock", "write", "resume"]
        var peaks = Array(repeating: UInt64(0), count: phases.count)
        var slowest = peaks, slowCounts = peaks, stallCounts = peaks
        #endif
        var samples = 0, batches = 0
        var slow = 0, stalled = 0
        var maxBatchUS: UInt64 = 0, maxOversleepUS: UInt64 = 0
        func sample() throws {
            guard let mem = MemorySample.current() else { throw ProbeError.invalidFrame }
            print("sample \(Int(elapsed())) \(batches * 8) \(mem.footprint) \(mem.resident) \(mem.peakResident)")
            fflush(nil)
        }
        func abortBatch(_ stage: String, _ index: Int, _ begin: UInt64) -> Never {
            let age = (DispatchTime.now().uptimeNanoseconds - begin) / 1000
            print("soak failed stage=\(stage) completed=\(batches) drained=\(index) ageUS=\(age) pumpFailed=\(failed.withLock { $0 })")
            #if NR_FLOW_TIMING
            print(pump.stalledBatch(since: begin))
            for i in phases.indices {
                print("partial \(phases[i]) peak=\(peaks[i]) worst=\(slowest[i]) slow=\(slowCounts[i]) stall=\(stallCounts[i])")
            }
            #endif
            fflush(nil)
            // In a standalone test a wedged worker must not trap the harness in stop().
            exit(1)
        }
        while elapsed() < Double(seconds) {
            if elapsed() >= Double(samples * 5) { try sample(); samples += 1 }
            let begin = DispatchTime.now().uptimeNanoseconds
            guard ready.wait(timeout: .now() + 5) == .success,
                  let callback = input.withLock({ let next = $0; $0 = nil; return next }), !failed.withLock({ $0 }) else { abortBatch("ready", 0, begin) }
            #if NR_FLOW_TIMING
            let dispatch = DispatchTime.now().uptimeNanoseconds
            #endif
            callback(requests)
            for index in requests.indices {
                guard drained.wait(timeout: .now() + 5) == .success, !failed.withLock({ $0 }) else {
                    abortBatch("reply", index, begin)
                }
            }
            #if NR_FLOW_TIMING
            let times = [begin, dispatch] + pump.batchMarks()
            #endif
            let completed = DispatchTime.now().uptimeNanoseconds
            let batchUS = (completed - begin) / 1000
            #if NR_FLOW_TIMING
            let marks = times + [completed]
            var dominant = 0, longest: UInt64 = 0
            for i in phases.indices {
                guard marks[i+1] >= marks[i] else { throw ProbeError.invalidFrame }
                let span = (marks[i+1] - marks[i]) / 1000
                if span > longest { longest = span; dominant = i }
                peaks[i] = max(peaks[i], span)
                if batchUS > maxBatchUS { slowest[i] = span }
            }
            if batchUS >= 100_000 { slowCounts[dominant] += 1 }
            if batchUS >= 500_000 { stallCounts[dominant] += 1 }
            #endif
            maxBatchUS = max(maxBatchUS, batchUS)
            if batchUS >= 100_000 { slow += 1 }
            if batchUS >= 500_000 { stalled += 1 }
            batches += 1
            Thread.sleep(forTimeInterval: Double(delay) / 1000)
            let pausedUS = (DispatchTime.now().uptimeNanoseconds - completed) / 1000
            let target = UInt64(delay) * 1000
            if pausedUS > target { maxOversleepUS = max(maxOversleepUS, pausedUS - target) }
        }
        try sample()
        try pump.stop()
        let count = batches * 8
        guard batches > 0, pump.counts == [count, count], received == [count/2,count/2],
              pump.bytes.port53Up == count, pump.bytes.port53Down == count else { throw ProbeError.invalidFrame }
        #if NR_FLOW_TIMING
        for i in phases.indices {
            print("span \(phases[i]) peak=\(peaks[i]) worst=\(slowest[i]) slow=\(slowCounts[i]) stall=\(stallCounts[i])")
        }
        #endif
        print("batches maxus=\(maxBatchUS) ge100ms=\(slow) ge500ms=\(stalled) oversleepus=\(maxOversleepUS)")
        print("soak passed seconds=\(seconds) packets=\(count) replies=\(count) samples=\(samples + 1)")
    }
}
