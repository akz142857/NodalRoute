import Foundation
@preconcurrency import NetworkExtension

#if os(macOS)
@main enum Measure {
    static func now() -> UInt64 { DispatchTime.now().uptimeNanoseconds }

    static func cpu() throws -> UInt64 {
        var usage = rusage()
        guard getrusage(RUSAGE_SELF, &usage) == 0 else { throw ProbeError.invalidFrame }
        let seconds = usage.ru_utime.tv_sec + usage.ru_stime.tv_sec
        return UInt64(seconds) * 1_000_000 + UInt64(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec)
    }

    static func exchange(_ channel: PacketChannel, _ queries: [NEPacket], transaction: UInt8 = 0x42) throws {
        try channel.send(queries)
        var seen = Set<UInt8>()
        while seen.count < 2 {
            for packet in try channel.receive() {
                let ipv4 = packet.protocolFamily == AF_INET
                let i = ipv4 ? 28 : 48
                let data = packet.data
                guard data.count > i + 12, data[i] == transaction, data[i+1] == (ipv4 ? 4 : 6),
                      data[i+2] & 0x80 != 0, data[i+3] & 15 == 0, data[i+7] == 1,
                      data.suffix(4) == Data([192, 0, 2, 42]), seen.insert(data[i+1]).inserted
                else { throw ProbeError.invalidFrame }
            }
        }
    }

    static func main() throws {
        #if DNS_BENCH
        if CommandLine.arguments.count == 2 {
            var config = Array(try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1])))
            let size = Int32(config.count)
            let id = NRBenchDNS(&config, size)
            guard id != 0 else { throw ProbeError.invalidFrame }
            let channel = PacketChannel(labID: id)
            // TEST-NET .2 → .42, preserving both UDP and IPv4 checksums.
            let queries = try OfflineCheck.queries().map { packet in
                var data = packet.data
                if packet.protocolFamily == AF_INET {
                    data[19] = 42
                    data[11] -= 40
                    data[27] -= 40
                } else {
                    data[39] = 66
                    data[47] -= 64
                }
                return NEPacket(data: data, protocolFamily: packet.protocolFamily)
            }
            // Vary DNS IDs and update the UDP checksum outside the measured interval.
            let pairs = (0..<250).map { index in
                let id = UInt8(truncatingIfNeeded: index + 0x43)
                return (id, queries.map { query in
                    var data = query.data
                    let i = query.protocolFamily == AF_INET ? 28 : 48
                    let old = Int(data[i-2]) * 256 + Int(data[i-1])
                    let sum = (old + (0x42 - Int(id)) * 256 + 65534) % 65535 + 1
                    data[i-2] = UInt8(sum >> 8)
                    data[i-1] = UInt8(sum & 255)
                    data[i] = id
                    return NEPacket(data: data, protocolFamily: query.protocolFamily)
                })
            }
            let before = now()
            try exchange(channel, queries)
            let cold = now() - before
            var values = [UInt64]()
            let cpuStart = try cpu()
            for (transaction, pair) in pairs {
                let start = now()
                try exchange(channel, pair, transaction: transaction)
                values.append(now() - start)
            }
            let result = ["coldNS": [cold], "pairNS": values, "cpuUS": [try cpu() - cpuStart]]
            try channel.stop()
            FileHandle.standardOutput.write(try JSONEncoder().encode(result))
            return
        }
        #endif
        #if XRAY || REFERENCE
        if CommandLine.arguments.count == 4 {
            var config = Array(try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1])))
            var der = Array(try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[2])))
            let size = Int32(config.count)
            let length = Int32(der.count)
            #if XRAY
            if CommandLine.arguments[3] == "dns" {
                let id = NRLabDNSStart(&config, size, &der, length)
                guard id != 0 else { throw ProbeError.invalidFrame }
                let channel = PacketChannel(labID: id)
                try exchange(channel, OfflineCheck.queries())
                try channel.stop()
                return
            }
            #endif
            var elapsed = [UInt64]()
            for i in 0...10 {
                let start = now()
                #if XRAY
                let channel = try PacketChannel()
                #endif
                guard NRLabEcho(&config, size, &der, length) == 0 else { throw ProbeError.invalidFrame }
                #if XRAY
                try channel.stop()
                #endif
                if i > 0 { elapsed.append(now() - start) }
            }
            FileHandle.standardOutput.write(try JSONEncoder().encode(elapsed))
            return
        }
        #endif
        #if LAB
        if CommandLine.arguments.count == 3 {
            var config = Array(try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1])))
            var der = Array(try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[2])))
            let size = Int32(config.count)
            let length = Int32(der.count)
            guard NRStartVPN(&config, size) == 0, NRStartSelected(&config, size) == 0,
                  NRM0StartRemote(nil, 0, &config, size) == 0,
                  NRLabEcho(&config, size, &der, length) == 0 else { throw ProbeError.invalidFrame }
            return
        }
        #endif
        let queries = try OfflineCheck.queries()
        var samples = [String: [UInt64]]()
        for i in 0...24 {
            let before = now()
            let channel = try PacketChannel()
            let ready = now()
            samples[i == 0 ? "firstStartNS" : "restartNS", default: []].append(ready - before)
            try exchange(channel, queries)
            try channel.stop()
        }
        let channel = try PacketChannel()
        for _ in 0..<100 { try exchange(channel, queries) }
        var durations = [UInt64]()
        durations.reserveCapacity(1000)
        let cpuStart = try cpu()
        for _ in 0..<1000 {
            let before = now()
            try exchange(channel, queries)
            durations.append(now() - before)
        }
        samples["cpuUS"] = [try cpu() - cpuStart]
        samples["pairNS"] = durations
        guard let memory = MemorySample.current() else { throw ProbeError.invalidFrame }
        samples["footprint"] = [memory.footprint]
        samples["resident"] = [memory.resident]
        samples["peak"] = [memory.peakResident]
        try channel.stop()
        guard try OfflineCheck.run(rounds: 64) == 128 else { throw ProbeError.invalidFrame }
        FileHandle.standardOutput.write(try JSONEncoder().encode(samples))
    }
}
#else
// Keep the Swift packet channel reachable in both unsigned linkage probes.
@_cdecl("NRLabOfflineCheck")
public func check() -> Int32 {
    (try? OfflineCheck.run(rounds: 1)) == 2 ? 0 : -1
}
#endif
