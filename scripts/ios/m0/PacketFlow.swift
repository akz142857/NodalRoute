// M0-A offline samples or M0-B isolated, authenticated test traffic.
import Foundation
@preconcurrency import NetworkExtension
import os

enum ProbeError: Error {
    case invalidFrame, engineFailure(Int32), writeFailed
}

final class PacketChannel: Sendable {
    #if NR_RELEASE_PROBE
    private let marker = ReleaseProbe.Marker(.channel)
    #endif
    private let id: UInt64
    var ruleHits: [UInt64]? {
        #if NR_XRAY_YES
        var values = [UInt64](repeating: 0, count: 67)
        return NRRouteHits(id, &values, 67) == 0 ? values : nil
        #else
        return nil
        #endif
    }
    #if NR_STOP_TIMING
    private let closeMicros = OSAllocatedUnfairLock(initialState: UInt64(0))
    var closeUS: UInt64 { closeMicros.withLock { $0 } }
    #endif
    private let stopResult = OSAllocatedUnfairLock<Int32?>(initialState: nil)
    private static let capacity: Int32 = 8 * (1280 + 2)

    init() throws {
        id = NRM0Start()
        guard id != 0 else { throw ProbeError.engineFailure(0) }
    }

    init(ticket: ProbeTicket, compiled: Data) throws {
        guard (1...16384).contains(compiled.count) else { throw ProbeError.invalidFrame }
        var request = Array(ticket.data.prefix(22))
        if ticket.scenario == .protocols { request.append(ticket.scenario.rawValue) }
        let size = Int32(request.count)
        var bytes = Array(compiled)
        defer {
            request.resetBytes(in: request.indices)
            bytes.resetBytes(in: bytes.indices)
        }
        id = NRM0StartRemote(&request, size, &bytes, Int32(compiled.count))
        guard id != 0 else { throw ProbeError.engineFailure(0) }
    }

    init(selected: Data, vpn: Bool = false) throws {
        guard (1...16384).contains(selected.count) else { throw ProbeError.invalidFrame }
        var bytes = Array(selected)
        defer { bytes.resetBytes(in: bytes.indices) }
        id = vpn ? NRStartVPN(&bytes, Int32(selected.count)) : NRStartSelected(&bytes, Int32(selected.count))
        guard id != 0 else { throw ProbeError.engineFailure(0) }
    }

    deinit { try? stop() }

    func stop() throws {
        // Stop, the failure callback and deinit can all run for one handle.
        // Join the first close and never block an old deinit on a new engine.
        let result = stopResult.withLock { cached in
            if let cached { return cached }
            #if NR_STOP_TIMING
            let before = DispatchTime.now().uptimeNanoseconds
            #endif
            let status = NRM0Stop(id)
            #if NR_STOP_TIMING
            closeMicros.withLock { $0 = (DispatchTime.now().uptimeNanoseconds - before) / 1000 }
            #endif
            cached = status
            return status
        }
        guard result == 0 || result == -3 else { throw ProbeError.engineFailure(result) }
    }

    func send(_ packets: [NEPacket]) throws {
        guard (1...8).contains(packets.count) else { throw ProbeError.invalidFrame }
        var input = [UInt8]()
        for packet in packets {
            let data = packet.data
            guard let first = data.first, data.count <= 1280,
                  (first >> 4 == 4 && packet.protocolFamily == AF_INET) ||
                  (first >> 4 == 6 && packet.protocolFamily == AF_INET6)
            else { throw ProbeError.invalidFrame }
            input += [UInt8(data.count >> 8), UInt8(truncatingIfNeeded: data.count)]
            input += data
        }
        let size = Int32(input.count)
        let result = NRM0Send(id, &input, size)
        guard result == 0 else { throw ProbeError.engineFailure(result) }
    }

    func receive(timeoutMS: Int32 = 2000) throws -> [NEPacket] {
        var output = [UInt8](repeating: 0, count: Int(Self.capacity))
        let n = NRM0Receive(id, &output, Self.capacity, timeoutMS)
        guard n > 0, n <= Self.capacity else { throw ProbeError.engineFailure(n) }
        var packets = [NEPacket]()
        var i = 0
        while i < n {
            guard packets.count < 8, i + 2 < n else { throw ProbeError.invalidFrame }
            let size = Int(output[i]) * 256 + Int(output[i + 1])
            i += 2
            let version = output[i] >> 4
            guard (1...1280).contains(size), i + size <= n, version == 4 || version == 6
            else { throw ProbeError.invalidFrame }
            packets.append(NEPacket(data: Data(output[i..<(i + size)]),
                                    protocolFamily: sa_family_t(version == 4 ? AF_INET : AF_INET6)))
            i += size
        }
        return packets
    }
}

// All mutable state and flow access are serialized under lock. The blocking
// receive runs independently. Never hold the lock while waiting for a packet.
public final class PacketPump: @unchecked Sendable {
    typealias Deliver = @Sendable ([NEPacket]) -> Void
    typealias Read = (@escaping Deliver) -> Void
    typealias Write = ([NEPacket]) -> Bool

    #if NR_RELEASE_PROBE
    private let marker = ReleaseProbe.Marker(.pump)
    #endif
    #if NR_STOP_TIMING
    var closeUS: UInt64 { channel.closeUS }
    #endif
    private let channel: PacketChannel
    var ruleHits: [UInt64]? { channel.ruleHits }
    private let lock = NSLock()
    private let input = DispatchQueue(label: "NodalRoute.M0.input")
    private let output = DispatchQueue(label: "NodalRoute.M0.output")
    private var read: Read?
    private var write: Write?
    private var failure: (@Sendable (Error) -> Void)?
    private var deferredBatch: [NEPacket]?
    private var closed = false

    #if NR_FLOW_TIMING
    // One in-flight batch in the standalone soak. No per-packet history.
    private var entered: UInt64 = 0
    private var submitted: UInt64 = 0
    private var returned: UInt64 = 0
    private var writing: UInt64 = 0
    private var finished: UInt64 = 0
    // A failed run must remain diagnosable even if a writer owns the lock.
    func stalledBatch(since start: UInt64) -> String {
        guard lock.try() else { return "lockBusy=1" }
        defer { lock.unlock() }
        return "accepted=\(accepted) written=\(written) input=\(entered >= start) sent=\(submitted >= start) reply=\(returned >= start) write=\(finished >= start)"
    }
    func batchMarks() -> [UInt64] {
        lock.withLock { [entered, submitted, max(submitted, returned), writing, finished] }
    }
    #endif

    private var accepted = 0
    private var written = 0

    private var upload: UInt64 = 0
    private var download: UInt64 = 0
    private var v6Up: UInt64 = 0
    private var v6Down: UInt64 = 0
    private var port53Up: UInt64 = 0
    private var port53Down: UInt64 = 0
    var bytes: (up: UInt64, down: UInt64, port53Up: UInt64, port53Down: UInt64, v6Up: UInt64, v6Down: UInt64) {
        lock.withLock { (upload, download, port53Up, port53Down, v6Up, v6Down) }
    }

    // Count transport headers only. Skip fragments and IPv6 extension headers.
    // No DNS payload, address or identifier leaves the packet pump.
    static func port53(_ data: Data, reply: Bool) -> Bool {
        data.withUnsafeBytes { (p: UnsafeRawBufferPointer) in
            guard p.count >= 20 else { return false }
            let offset: Int
            let proto: UInt8
            switch p[0] >> 4 {
            case 4:
                guard p[6] & 0x3f == 0, p[7] == 0 else { return false }
                offset = Int(p[0] & 15) * 4
                guard offset >= 20 else { return false }
                proto = p[9]
            case 6:
                offset = 40
                proto = p[6]
            default: return false
            }
            guard (proto == 6 && p.count >= offset + 20) || (proto == 17 && p.count >= offset + 8) else { return false }
            let position = offset + (reply ? 0 : 2)
            return p[position] == 0 && p[position + 1] == 53
        }
    }

    var counts: [Int] { lock.withLock { [accepted, written] } }

    public init() throws { channel = try PacketChannel() }
    init(selected: Data, vpn: Bool = false) throws { channel = try PacketChannel(selected: selected, vpn: vpn) }
    init(ticket: ProbeTicket, compiled: Data) throws { channel = try PacketChannel(ticket: ticket, compiled: compiled) }

    deinit { try? stop() }

    public func start(_ flow: NEPacketTunnelFlow, failed: @escaping @Sendable (Error) -> Void) throws {
        try start(read: { receive in flow.readPacketObjects(completionHandler: receive) },
                  write: flow.writePacketObjects, failed: failed)
    }

    // Callbacks execute under lock. Read must only schedule delivery, and
    // neither callback may re-enter the pump. An OS flow owns the pending read.
    func start(read: @escaping Read, write: @escaping Write,
               failed: @escaping @Sendable (Error) -> Void) throws {
        try lock.withLock {
            guard !closed, self.read == nil else { throw ProbeError.engineFailure(-3) }
            self.read = read
            self.write = write
            failure = failed
            armRead()
        }
        output.async { [weak self, channel] in
            // Use a bounded receive even for the long-lived worker. Keep the
            // active deadline short, then back off to the original idle rate.
            // Expiry never resends a datagram or changes the generation.
            var timeout: Int32 = 125
            while true {
                do {
                    try autoreleasepool {
                        let replies = try channel.receive(timeoutMS: timeout)
                        timeout = 125
                        try self?.deliver(replies)
                    }
                } catch ProbeError.engineFailure(-4) {
                    timeout = min(2000, timeout * 2)
                } catch {
                    self?.fail(error)
                    return
                }
            }
        }
    }

    public func stop() throws {
        try lock.withLock {
            closed = true
            read = nil
            write = nil
            failure = nil
            deferredBatch = nil
            try channel.stop()
        }
    }

    private func fail(_ error: Error) {
        let notify = lock.withLock {
            defer { failure = nil; closed = true }
            return failure
        }
        try? stop()
        notify?(error)
    }

    private func armRead() {
        read? { [weak self] packets in
            self?.input.async { [weak self] in
                guard let self else { return }
                do {
                    try self.lock.withLock {
                        guard !self.closed else { return }
                        #if NR_FLOW_TIMING
                        self.entered = DispatchTime.now().uptimeNanoseconds
                        #endif
                        // NE can deliver more packets than the fixed ABI batch.
                        // Each chunk crosses independently. Keep the unsent tail on backpressure.
                        try self.submit(packets)
                    }
                } catch { self.fail(error) }
            }
        }
    }

    // At most one additional validated batch while the Go queue is full.
    // Resume only when the output worker frees capacity, never by spinning.
    private func submit(_ packets: [NEPacket]) throws {
        deferredBatch = nil
        for offset in stride(from: 0, to: packets.count, by: 8) {
            let batch = Array(packets[offset..<min(offset + 8, packets.count)])
            do {
                try channel.send(batch)
                #if NR_FLOW_TIMING
                submitted = DispatchTime.now().uptimeNanoseconds
                #endif
                accepted += batch.count
                for packet in batch {
                    let data = packet.data
                    upload += UInt64(data.count)
                    if packet.protocolFamily == AF_INET6 { v6Up += 1 }
                    if Self.port53(data, reply: false) { port53Up += 1 }
                }
            } catch ProbeError.engineFailure(-2) {
                deferredBatch = Array(packets[offset...])
                return
            }
        }
        armRead()
    }

    private func deliver(_ replies: [NEPacket]) throws {
        #if NR_FLOW_TIMING
        let ready = DispatchTime.now().uptimeNanoseconds
        #endif
        try lock.withLock {
            guard !closed else { return }
            #if NR_FLOW_TIMING
            returned = ready
            writing = DispatchTime.now().uptimeNanoseconds
            #endif
            guard write?(replies) == true else { throw ProbeError.writeFailed }
            #if NR_FLOW_TIMING
            finished = DispatchTime.now().uptimeNanoseconds
            #endif
            written += replies.count
            for packet in replies {
                let data = packet.data
                download += UInt64(data.count)
                if packet.protocolFamily == AF_INET6 { v6Down += 1 }
                if Self.port53(data, reply: true) { port53Down += 1 }
            }
            if let deferredBatch { try submit(deferredBatch) }
        }
    }
}

enum OfflineCheck {
    static func queries() throws -> [NEPacket] {
        try [Int32(4), 6].map { version in
            var data = [UInt8](repeating: 0, count: 1280)
            let size = NRM0Fixture(version, &data, 1280)
            guard size > 0, size <= 1280 else { throw ProbeError.invalidFrame }
            return NEPacket(data: Data(data.prefix(Int(size))),
                            protocolFamily: sa_family_t(version == 4 ? AF_INET : AF_INET6))
        }
    }

    // Run on a background thread. The same pump handles simulated callbacks
    // and the public packet-flow adapter. Stop joins in-flight writes before
    // the final counts are read.
    static func run(rounds: Int) throws -> Int {
        guard (1...1024).contains(rounds) else { throw ProbeError.invalidFrame }
        let pump = try PacketPump()
        let requests = try queries()
        let finished = DispatchSemaphore(value: 0)
        var sent = 0
        var received = [0, 0]
        var valid = true
        try pump.start(read: { receive in
            guard sent < rounds else { return }
            sent += 1
            receive(requests)
        }, write: { replies in
            for reply in replies {
                let ipv4 = reply.protocolFamily == AF_INET
                let dns = ipv4 ? 28 : 48
                let data = reply.data
                let index = ipv4 ? 0 : 1
                guard received[index] < rounds, data.count > dns + 12,
                      data[dns] == 0x42, data[dns + 1] == (ipv4 ? 4 : 6), data[dns + 2] & 0x80 != 0,
                      data.suffix(4) == Data([192, 0, 2, 42]) else {
                    valid = false
                    return false
                }
                received[index] += 1
            }
            if received == [rounds, rounds] { finished.signal() }
            return true
        }, failed: { _ in finished.signal() })
        let outcome = finished.wait(timeout: .now() + 10)
        try pump.stop()
        guard outcome == .success, valid, sent == rounds, received == [rounds, rounds]
        else { throw ProbeError.invalidFrame }
        return received[0] + received[1]
    }
}
