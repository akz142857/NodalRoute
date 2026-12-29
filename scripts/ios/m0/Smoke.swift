import Foundation
import NetworkExtension

@main
enum Smoke {
    // Keep the pending OS-style callback alive beyond stop. Neither the
    // callback nor a blocked output worker may keep the retired pump alive.
    private static func checkPumpLifetime() throws {
        final class Owner {}
        weak var retired: PacketPump?
        weak var retainedOwner: Owner?
        var pending: PacketPump.Deliver?
        do {
            let owner = Owner()
            let pump = try PacketPump()
            retired = pump
            retainedOwner = owner
            try pump.start(read: { receive in pending = receive }, write: { [owner] _ in
                withExtendedLifetime(owner) { false }
            }, failed: { _ in fatalError("stop notified a cancelled read") })
            DispatchQueue.concurrentPerform(iterations: 8) { _ in
                do { try pump.stop() } catch { fatalError("duplicate stop failed") }
            }
            try pump.stop()
        }
        let deadline = ContinuousClock.now.advanced(by: .seconds(2))
        while retired != nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.001) }
        guard retired == nil, retainedOwner == nil, let pending else {
            fatalError("retired pump or flow callback survived stop")
        }
        let next = try PacketChannel()
        defer { try? next.stop() }
        pending(try OfflineCheck.queries())
        do {
            _ = try next.receive(timeoutMS: 25)
            fatalError("late read reached the next generation")
        } catch ProbeError.engineFailure(-4) {}
        print("Concurrent stop, pump release and retained read isolation passed")
    }

    private static func checkIdleResume() throws {
        let pump = try PacketPump()
        defer { try? pump.stop() }
        var input: PacketPump.Deliver?
        let drained = DispatchSemaphore(value: 0)
        try pump.start(read: { input = $0 }, write: { batch in
            for _ in batch { drained.signal() }
            return true
        }, failed: { _ in fatalError("idle receive lost the pump") })
        guard let deliver = input else { throw ProbeError.invalidFrame }
        // Cross three idle deadlines and then verify the same reader.
        Thread.sleep(forTimeInterval: 1.15)
        deliver(try OfflineCheck.queries())
        for _ in 0..<2 where drained.wait(timeout: .now() + 5) != .success { throw ProbeError.writeFailed }
        try pump.stop()
        precondition(pump.counts == [2, 2])
        print("Idle receive backoff, same-generation resume and cancellation passed")
    }

    static func main() async throws {
        if CommandLine.arguments.dropFirst().first == "--profile-batch" {
            try await ProfileStoreChecks.batchMeasurement()
            return
        }
        if CommandLine.arguments.dropFirst().first == "--desktop-interop" {
            let password = "Synthetic test only 37"
            let rows = try ProfileBackup.desktopItems(FileHandle.standardInput.readDataToEndOfFile(), password: password)
            precondition(rows.count == 2)
            let source = Data(rows[1].raw.utf8)
            let parsed = try NodeCompilation.compile(source)
            let value = ProfileBackup(source: source, selected: 0, identities: parsed.identities,
                                      policy: RoutePolicy(), subscription: nil, favorites: [], name: rows[1].name)
            FileHandle.standardOutput.write(try value.desktopData(password: password))
            return
        }
        if CommandLine.arguments.dropFirst().first == "--compile-tls" {
            let node = try NodeCompilation.compile(FileHandle.standardInput.readDataToEndOfFile())
            try node.load()
            FileHandle.standardOutput.write(Data(node.config.utf8))
            return
        }
        if CommandLine.arguments.dropFirst().first == "--compile-loopback" {
            let input = Array(FileHandle.standardInput.readDataToEndOfFile())
            guard input.count == 18 else { throw ProbeError.invalidFrame }
            let port = Int(input[0]) * 256 + Int(input[1])
            let secret = Data(input.dropFirst(2)).base64EncodedString()
            let user = Data("2022-blake3-aes-128-gcm:\(secret)".utf8).base64EncodedString()
            let links = "ss://aes-128-gcm:unused@other.test:443#Other\nss://\(user)@127.0.0.1:\(port)#Selected"
            let node = try NodeCompilation.compile(Data(links.utf8), selected: 1)
            guard node.names == ["Other", "Selected"], !node.config.contains("other.test") else { throw NodeError.invalid }
            try node.load()
            FileHandle.standardOutput.write(Data(node.config.utf8))
            return
        }
        let uri = Data("ss://aes-128-gcm:test@node.test:443#Example".utf8)
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        try uri.write(to: file)
        let imported = try NodeCompilation.compile(NodeSource.file(file).read())
        precondition(imported.names == ["Example"])
        try Data(repeating: 97, count: NodeCompilation.limit + 1).write(to: file)
        do {
            _ = try NodeSource.file(file).read()
            fatalError("oversized file accepted")
        } catch NodeError.limit {}
        await checkVPN()
        try await ProfileStoreChecks.run()
        for raw in [uri, uri.base64EncodedData(),
                    Data("proxies:\n  - {name: Example, type: ss, server: node.test, port: 443, cipher: aes-128-gcm, password: test}".utf8),
                    Data(#"{"type":"shadowsocks","server":"node.test","server_port":443,"tag":"Example","method":"aes-128-gcm","password":"test"}"#.utf8)] {
            let result = try NodeCompilation.compile(raw)
            precondition(result.names == ["Example"] && result.method == "aes-128-gcm")
            try result.load()
        }
        for (method, size) in [("aes-256-gcm", 32), ("chacha20-ietf-poly1305", 32),
                               ("2022-blake3-aes-128-gcm", 16), ("2022-blake3-aes-256-gcm", 32),
                               ("2022-blake3-chacha20-poly1305", 32)] {
            let secret = Data(repeating: 7, count: size).base64EncodedString()
            let user = Data("\(method):\(secret)".utf8).base64EncodedString()
            try NodeCompilation.compile(Data("ss://\(user)@[2001:db8::2]:443#Test".utf8)).load()
        }
        precondition((try? NodeCompilation.compile(Data("ss://bad".utf8))) == nil)
        print("Swift → Rust → mobile engine: all six methods loaded and closed")
        var ticket = Data([10, 0, 0, 1, 0x20, 1]) + Data(repeating: 0, count: 16)
        let expiry = UInt64(Date().timeIntervalSince1970 + 60)
        ticket.append(withUnsafeBytes(of: expiry.bigEndian) { Data($0) })
        let parsed = try ProbeTicket(ticket)
        let compiled = try NodeCompilation.probe(parsed)
        precondition(!compiled.isEmpty)
        try ProfileStoreChecks.probeDelivery(ticket, compiled)
        precondition((try? PacketChannel(selected: Data("{}".utf8))) == nil)
        precondition((try? PacketChannel(selected: Data(repeating: 0, count: 16385))) == nil)
        // Deliberately invalid (empty) input never reaches preflight.
        do {
            _ = try PacketChannel(ticket: parsed, compiled: Data())
            fatalError("missing profile accepted")
        } catch ProbeError.invalidFrame {}
        precondition(parsed.server == "10.0.0.1")
        for i in [0, 4, 22] {
            var bad = ticket
            if i == 22 { bad.removeLast(8); bad.append(Data(repeating: 0, count: 8)) }
            else { bad[i] = 0 }
            precondition((try? ProbeTicket(bad)) == nil)
        }
        precondition((try? ProbeTicket(ticket.dropLast())) == nil)
        for mode: UInt8 in 0...3 {
            let selected = try ProbeTicket(ticket + Data([mode]))
            precondition(selected.scenario.rawValue == mode)
        }
        precondition((try? ProbeTicket(ticket + Data([4]))) == nil)
        let first = UUID()
        let result = PumpReport(generation: first, process: 42, counts: [1, 1])
        precondition(result.valid(for: first) && !result.valid(for: UUID()))
        precondition(!PumpReport(generation: first, process: 42, counts: [0, 4]).valid(for: first))
        let previous = ProbeProfile.expected("one", provider: "extension")
        precondition(previous != .expected("two", provider: "extension"))
        precondition(previous != .expected("one", provider: "other"))
        precondition(previous != ProbeProfile(owner: "one", provider: "extension", name: previous.name,
                                             server: previous.server, automatic: true, fullTunnel: false))
        var path = Handoff()
        path.observe(online: true, wifi: true, cellular: false)
        let before = path.revision
        precondition(!path.stable(.wifi, after: 0, at: path.changed))
        path.observe(online: true, wifi: true, cellular: true)
        precondition(!path.stable(.cellular, after: before, at: path.changed + .seconds(3)))
        path.observe(online: false, wifi: false, cellular: true)
        precondition(path.link == .unknown)
        path.observe(online: true, wifi: false, cellular: true)
        precondition(path.stable(.cellular, after: before, at: path.changed + .seconds(2)))
        let mobile = path.revision
        path.observe(online: true, wifi: true, cellular: false)
        precondition(path.stable(.wifi, after: mobile, at: path.changed + .seconds(2)))
        if CommandLine.arguments.count == 2 {
            let messages = [false, true].map { ipv6 in
                let probe = DNSProbe(ipv6: ipv6)
                return [probe.query, probe.expected]
            }
            try JSONEncoder().encode(messages).write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
        }
        print("Profile, generation, handoff and ticket guards passed")
        try checkPumpLifetime()
        try checkIdleResume()
        let count = try OfflineCheck.run(rounds: 128)
        precondition(count == 256)
        let channel = try PacketChannel()
        let queries = try OfflineCheck.queries()
        do {
            _ = try PacketChannel()
            fatalError("second start accepted")
        } catch ProbeError.engineFailure(0) {}
        let mismatch = NEPacket(data: queries[0].data, protocolFamily: queries[1].protocolFamily)
        do {
            try channel.send([queries[0], mismatch])
            fatalError("accepted a family mismatch")
        } catch ProbeError.invalidFrame {}
        var altered = queries[1].data
        altered[1] ^= 1
        do {
            try channel.send([queries[0], NEPacket(data: altered, protocolFamily: queries[1].protocolFamily)])
            fatalError("accepted a non-fixture")
        } catch ProbeError.engineFailure(-1) {}
        do {
            _ = try channel.receive(timeoutMS: 25)
            fatalError("partial batch injected")
        } catch ProbeError.engineFailure(-4) {}
        try channel.stop()
        let batchPump = try PacketPump()
        let burst = Array(repeating: queries, count: 9).flatMap { $0 }
        var submitted = false
        let drained = DispatchSemaphore(value: 0)
        var received = 0
        var countBytes: UInt64 = 0
        try batchPump.start(read: { receive in
            guard !submitted else { return }
            submitted = true
            receive(burst)
        }, write: { batch in
            received += batch.count
            for packet in batch { countBytes += UInt64(packet.data.count) }
            if received == burst.count { drained.signal() }
            return true
        }, failed: { _ in fatalError("large flow batch failed") })
        precondition(drained.wait(timeout: .now() + 5) == .success)
        let totals = batchPump.bytes
        precondition(totals.up == burst.reduce(UInt64(0)) { $0 + UInt64($1.data.count) })
        precondition(totals.down == countBytes && countBytes > 0)
        precondition(totals.port53Up == burst.count && totals.port53Down == burst.count)
        var fragment = queries[0].data
        fragment[6] = 0x20
        precondition(!PacketPump.port53(fragment, reply: false))
        precondition(!PacketPump.port53(Data(fragment.prefix(7)), reply: false))
        try batchPump.stop()
        let pump = try PacketPump()
        let notified = DispatchSemaphore(value: 0)
        var late: PacketPump.Deliver?
        var sent = false
        try pump.start(read: { receive in
            if sent { late = receive; return }
            sent = true
            receive(queries)
        }, write: { _ in false }, failed: { error in
            guard case ProbeError.writeFailed = error else { fatalError("unexpected pump failure") }
            notified.signal()
        })
        precondition(notified.wait(timeout: .now() + 5) == .success)
        precondition(pump.bytes.up == queries.reduce(UInt64(0)) { $0 + UInt64($1.data.count) })
        precondition(pump.bytes.down == 0 && pump.bytes.port53Down == 0)
        try pump.stop()
        let next = try PacketChannel()
        do {
            try channel.send(queries)
            fatalError("stale session accepted")
        } catch ProbeError.engineFailure(-3) {}
        try channel.stop()
        guard let late else { fatalError("reader not rearmed") }
        late(queries)
        do {
            _ = try next.receive(timeoutMS: 25)
            fatalError("stale callback injected into new session")
        } catch ProbeError.engineFailure(-4) {}
        try next.send(queries)
        let replies = try next.receive()
        precondition(!replies.isEmpty)
        try next.stop()
        print("NEPacket IPv4/IPv6: \(count) replies, invalid batch, timeout, failed write and restart checks passed")
    }
}
