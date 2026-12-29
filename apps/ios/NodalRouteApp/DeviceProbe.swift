import SwiftUI
@preconcurrency import NetworkExtension
import Network
import Security

#if NR_STORE
// Keep the observable surface for shared views. No ticket, test manager,
// local listener, or temporary profile implementation in the store app.
@MainActor
final class DeviceProbe: ObservableObject {
    let running = false
    let connection = ConnectionState()
}
#else
// A test ticket is copied to the app's tmp directory over the developer
// connection. Only the random owner identifier goes into VPN preferences.
@MainActor
final class DeviceProbe: ObservableObject {
    @Published private(set) var running = false
    @Published private(set) var message: LocalizedStringKey = "Waiting for a test ticket"
    @Published private(set) var ready = false
    @Published private(set) var counts: [Int] = []
    private var verifiedToken: UUID?
    @Published private(set) var connection = ConnectionState()

    private static let disabledOwnerKey = "m1.disabledOwner"
    private static let ownerKey = "m0b.owner"
    private static let validationOwnerKey = "m1.validationOwner"
    private let temp = FileManager.default.temporaryDirectory
    private let bundle = Bundle.main.bundleIdentifier! + ".PacketTunnel"
    private var ticket: ProbeTicket?
    var needsCleanup: Bool { owner != nil }
    private var owner: String? { UserDefaults.standard.string(forKey: Self.ownerKey) }
    private var reply: Data?
    private var stats: Data?
    private var generation: UUID?
    private var request: UUID?
    private var path = Handoff()
    private var monitor: NWPathMonitor?
    private var phase = "profile"
    @Published private(set) var scenario = ProbeTicket.Scenario.smoke
    private var armURL: URL { temp.appendingPathComponent("m0b.arm") }
    private var receiptURL: URL { temp.appendingPathComponent("m0b.receipt") }

    private func update(_ text: LocalizedStringKey, _ stage: String) {
        message = text
        // The only exported device evidence is a stage label and packet counts.
        let record = ([stage] + counts.map(String.init)).joined(separator: " ")
        try? Data(record.utf8).write(to: temp.appendingPathComponent("m0b.result"),
                                    options: [.atomic, .completeFileProtection])
    }

    func refresh() {
        guard !running else { return }
        let url = temp.appendingPathComponent("m0b.ticket")
        if let data = try? Data(contentsOf: url) {
            do {
                try FileManager.default.removeItem(at: url)
                ticket = try ProbeTicket(data)
                scenario = ticket?.scenario ?? .smoke
                counts = []
            } catch { ticket = nil }
        }
        ready = ticket != nil || owner != nil
        if owner != nil {
            update("Clean up the previous test first", "cleanup-pending")
        } else if ticket != nil {
            update("Ready for the device test", "ready")
        }
    }

    func run() async {
        guard !running else { return }
        running = true
        defer { running = false; ready = ticket != nil || owner != nil }
        if let owner {
            do {
                try await cleanup(owner)
                update("Test profile removed", "clean")
            } catch { update("Check the test profile in VPN settings", "cleanup-failed") }
            return
        }
        guard let ticket, (try? ProbeTicket(ticket.data)) != nil else {
            self.ticket = nil
            update("Request a new test ticket", "expired")
            return
        }
        phase = "profile"
        let run = UUID().uuidString
        counts = []
        path = Handoff()
        reply = nil
        stats = nil
        var passed = false
        do {
            let manager = try await install(run)
            if ticket.scenario == .handoff {
                phase = "wifi"
                startMonitoring()
                try await wait(8) { self.path.stable(.wifi, after: 0) }
            }
            let session = try await connect(manager, run, ticket)
            let first = try await verifyTCP(session)
            switch ticket.scenario {
            case .smoke: break
            case .recovery: try await recovery(manager, run, ticket, first)
            case .protocols: try await protocols(session)
            case .handoff: try await handoff(manager, run, ticket)
            }
            passed = true
        } catch {
            // Never export provider errors, which may contain endpoint information.
            if owner != run {
                if phase == "profile" { update("Existing VPN profile left unchanged", "conflict") }
                return
            }
        }
        if passed || ticket.scenario != .smoke { self.ticket = nil }
        generation = nil
        request = nil
        monitor?.cancel()
        monitor = nil
        try? FileManager.default.removeItem(at: armURL)
        try? FileManager.default.removeItem(at: receiptURL)
        update("Removing the test VPN profile", passed ? "verified" : "failed-" + phase)
        do {
            try await cleanup(run)
            if passed {
                switch ticket.scenario {
                case .smoke: update("Device round trip verified", "passed")
                case .recovery: update("Recovery verified", "passed-recovery")
                case .protocols: update("TCP, UDP and DNS verified", "passed-protocols")
                case .handoff: update("Wi-Fi restored after cellular transition", "passed-handoff")
                }
            } else {
                switch phase {
                case "profile": update("Check VPN permission and retry", "failed-profile")
                case "start": update("Check Wi-Fi and the test peer", "failed-start")
                case "tcp": update("TCP probe failed. Retry on the same Wi-Fi.", "failed-tcp")
                case "counts": update("Extension counters unavailable", "failed-counts")
                default: update("Test failed at \(phase). Check the peer and retry.", "failed-" + phase)
                }
            }
        } catch { update("Check the test profile in VPN settings", "cleanup-failed") }
    }

    private enum InstallMode { case ticket, disabledCheck, enabledCheck, controlled }

    private func install(_ run: String, mode: InstallMode = .ticket) async throws -> NETunnelProviderManager {
        guard owner == nil, try await NETunnelProviderManager.loadAllFromPreferences().isEmpty else {
            update("Existing VPN profile left unchanged", "conflict")
            throw DeliveryError.unavailable
        }
        update("Allow the temporary VPN profile", "authorizing")
        let manager = NETunnelProviderManager()
        let config = NETunnelProviderProtocol()
        config.providerBundleIdentifier = bundle
        config.serverAddress = "NodalRoute M0-B"
        config.providerConfiguration = ["probe": run]
        manager.protocolConfiguration = config
        manager.localizedDescription = "NodalRoute M0-B"
        // Enabling a second enterprise VPN can displace another app's VPN.
        manager.isEnabled = mode != .disabledCheck
        if mode == .disabledCheck { UserDefaults.standard.set(run, forKey: Self.disabledOwnerKey) }
        if mode != .ticket { UserDefaults.standard.set(run, forKey: Self.validationOwnerKey) }
        UserDefaults.standard.set(run, forKey: Self.ownerKey)
        try await manager.saveToPreferences()
        return manager
    }

    var deliveryUnclaimed: Bool {
        ["hello-timeout", "hello-empty", "hello-disabled"].contains(deliveryStage)
    }
    private var deliveryStage = "initial" {
        didSet {
            #if DEBUG && !targetEnvironment(simulator)
            if let checkID {
                let evidence = Data("\(checkID.uuidString) \(deliveryStage)".utf8)
                try? evidence.write(to: temp.appending(path: "m1.result"), options: [.atomic, .completeFileProtection])
            }
            #endif
        }
    }

    #if DEBUG && !targetEnvironment(simulator)
    private var checkID: UUID?

    // Only the development launch argument selects this isolated, fixed fixture.
    // No operator-supplied endpoint or configuration is accepted here.
    func runDeliveryFixture(_ id: UUID) async {
        guard checkID == nil, !running else { return }
        checkID = id
        deliveryStage = "fixture"
        let store = ProfileStore(directory: temp.appending(path: "m1-fixture"),
                                 index: DeviceIndex(account: "delivery-fixture"))
        do {
            if let old = try await store.profileDirectory() {
                _ = try await store.perform(.clear, expected: old.token)
            }
            let sample = Data("trojan://example@peer.test:443?security=tls&type=ws&path=%2Fsocket".utf8)
            guard let profile = try await store.perform(.save(.text(sample), 0)) else { throw DeliveryError.invalid }
            do {
                try await verifyDelivery(expected: profile.id, store: store)
            } catch {
                _ = try? await store.perform(.clear, expected: profile.id)
                throw error
            }
            deliveryStage = "clear"
            _ = try await store.perform(.clear, expected: profile.id)
            guard !needsCleanup, try await store.profileDirectory() == nil else { throw DeliveryError.invalid }
            deliveryStage = "passed"
            message = "Extension verified this version"
        } catch {
            deliveryStage = needsCleanup ? "cleanup-pending" : "failed-" + deliveryStage
            message = needsCleanup ? "Check the test profile in VPN settings" : "Delivery failed. Check permissions and retry."
        }
        checkID = nil
    }
    #endif

    private func checkProvider(_ session: NETunnelProviderSession) async throws {
        let hello = DeliveryHello()
        let tag = UUID()
        request = tag
        stats = nil
        defer { request = nil; stats = nil }
        deliveryStage = "hello-send"
        do {
            try session.sendProviderMessage(hello.request) { [weak self] data in
                Task { @MainActor in
                    if self?.request == tag { self?.stats = data ?? Data() }
                }
            }
        } catch {
            let problem = error as NSError
            if problem.domain == NEVPNErrorDomain, problem.code == NEVPNError.configurationDisabled.rawValue {
                deliveryStage = "hello-disabled"
            }
            throw error
        }
        deliveryStage = "hello-wait"
        do { try await wait(12) { self.stats != nil } }
        catch {
            deliveryStage = Task.isCancelled ? "cancelled" : "hello-timeout"
            throw error
        }
        guard let stats, hello.accepts(stats) else {
            deliveryStage = stats?.isEmpty == true ? "hello-empty" : "hello-mismatch"
            throw DeliveryError.rejected
        }
    }

    // This operation never calls startTunnel or installs network settings.
    func verifyDelivery(expected: UUID, store: ProfileStore = .shared, enableForCheck: Bool = false) async throws {
        guard !running, owner == nil else { throw DeliveryError.unavailable }
        running = true
        defer { running = false; ready = ticket != nil || owner != nil }
        verifiedToken = nil
        deliveryStage = "initial"
        let run = UUID()
        #if targetEnvironment(simulator)
        let pending = try await store.prepareDelivery(expected: expected, owner: run)
        defer { SharedDeliveryKeys.shared.revoke(pending.id) }
        let receipt = try await Task.detached {
            try ConfigDelivery.validate(pending.wire, owner: run)
        }.value
        guard pending.accepts(receipt) else { throw DeliveryError.rejected }
        #else
        do {
            deliveryStage = "authorize"
            _ = try await install(run.uuidString, mode: enableForCheck ? .enabledCheck : .disabledCheck)
            deliveryStage = "reload"
            let saved = try await NETunnelProviderManager.loadAllFromPreferences()
            guard saved.count == 1, let manager = saved.first else { throw DeliveryError.unavailable }
            try await manager.loadFromPreferences()
            deliveryStage = "ownership"
            guard owned(manager, run.uuidString), owner == run.uuidString,
                  let session = manager.connection as? NETunnelProviderSession,
                  session.status == .disconnected else { throw DeliveryError.unavailable }
            try await checkProvider(session)
            deliveryStage = "hello-reload"
            try await manager.loadFromPreferences()
            guard owner == run.uuidString, owned(manager, run.uuidString),
                  let session = manager.connection as? NETunnelProviderSession,
                  session.status == .disconnected else { throw DeliveryError.unavailable }
            deliveryStage = "prepare"
            let pending = try await store.prepareDelivery(expected: expected, owner: run)
            defer {
                SharedDeliveryKeys.shared.revoke(pending.id)
                request = nil
                stats = nil
            }
            request = pending.id
            stats = nil
            guard session.status == .disconnected, owner == run.uuidString else { throw DeliveryError.unavailable }
            deliveryStage = "send"
            try session.sendProviderMessage(pending.wire) { [weak self] data in
                Task { @MainActor in
                    if self?.request == pending.id { self?.stats = data ?? Data() }
                }
            }
            deliveryStage = "waiting"
            do {
                try await wait(24) { self.stats != nil }
            } catch {
                if let absent = try? SharedDeliveryKeys.shared.isAbsent(pending.id) {
                    deliveryStage = absent ? "timeout-consumed" : "timeout-unclaimed"
                } else {
                    deliveryStage = "keychain-unavailable"
                }
                throw error
            }
            if stats?.isEmpty == true {
                deliveryStage = try SharedDeliveryKeys.shared.isAbsent(pending.id) ? "rejected" : "unclaimed"
            } else {
                deliveryStage = "authenticate"
            }
            guard let stats, pending.accepts(stats), try SharedDeliveryKeys.shared.isAbsent(pending.id),
                  session.status == .disconnected else {
                throw DeliveryError.rejected
            }
        } catch {
            if owner == run.uuidString {
                try await cleanup(run.uuidString, allowStop: false)
                update("Test profile removed", "clean")
            }
            throw error
        }
        deliveryStage = "cleanup"
        try await cleanup(run.uuidString, allowStop: false)
        update("Test profile removed", "clean")
        #endif
        guard try await store.profileDirectory()?.token == expected else { throw ProfileError.stale }
        if store === ProfileStore.shared { verifiedToken = expected }
    }

    #if !targetEnvironment(simulator)
    // A fresh, user-confirmed test session, separate from verification and
    // M0 tickets. No profile pointer or automatic connection is persisted.
    func testSelected(expected: UUID) async throws {
        guard !running, owner == nil, verifiedToken == expected else { throw DeliveryError.unavailable }
        running = true
        defer {
            running = false
            generation = nil
            request = nil
            ready = ticket != nil || owner != nil
        }
        guard try await ProfileStore.shared.profileDirectory()?.token == expected else { throw ProfileError.stale }
        counts = []
        let run = UUID(), id = UUID()
        do {
            let manager = try await install(run.uuidString, mode: .controlled)
            try await manager.loadFromPreferences()
            guard owned(manager, run.uuidString), owner == run.uuidString,
                  let session = manager.connection as? NETunnelProviderSession,
                  session.status == .disconnected else { throw DeliveryError.unavailable }
            let pending = try await ProfileStore.shared.prepareDelivery(expected: expected, owner: run,
                                                                         startGeneration: id)
            defer { SharedDeliveryKeys.shared.revoke(pending.id) }
            guard session.status == .disconnected, owner == run.uuidString,
                  owned(manager, run.uuidString) else { throw DeliveryError.unavailable }
            generation = id
            update("Checking the remote peer", "selected-start")
            try session.startTunnel(options: ["delivery": pending.wire as NSData, "run": run.uuidString as NSString,
                                              "generation": id.uuidString as NSString, "selected": NSNumber(value: true)])
            // Never stop an externally started session if startTunnel threw.
            UserDefaults.standard.removeObject(forKey: Self.validationOwnerKey)
            try await wait(16) { session.status == .connected }
            guard try SharedDeliveryKeys.shared.isAbsent(pending.id),
                  try await ProfileStore.shared.profileDirectory()?.token == expected else {
                throw DeliveryError.rejected
            }
            let proof = ConnectionState.Session(token: expected, owner: run, generation: id)
            let observation = connection.begin()
            connection.observe(SystemVPN.phase(manager), session: proof, for: observation)
            try await verifySelectedTLS()
            let evidence = try await report(session)
            guard evidence.valid(for: id), try await ProfileStore.shared.profileDirectory()?.token == expected,
                  session.status == .connected, generation == id, owner == run.uuidString,
                  owned(manager, run.uuidString) else {
                throw DeliveryError.rejected
            }
            connection.confirm(proof, for: observation)
            counts = evidence.counts
        } catch {
            if owner == run.uuidString {
                try await cleanup(run.uuidString)
                update("Test profile removed", "selected-failed-clean")
            }
            throw error
        }
        try await cleanup(run.uuidString)
        update("Node test passed. Temporary VPN removed.", "selected-passed")
    }

    // Use the same fixed TLS identity as the Go preflight. The OS opens
    // only the TEST-NET address, bound to the tunnel source, without DNS.
    private func verifySelectedTLS() async throws {
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, "www.apple.com")
        sec_protocol_options_set_min_tls_protocol_version(tls.securityProtocolOptions, .TLSv12)
        let params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        params.requiredLocalEndpoint = .hostPort(host: NWEndpoint.Host(ProbeTicket.local), port: .any)
        let connection = NWConnection(host: NWEndpoint.Host(ProbeTicket.destination),
                                      port: NWEndpoint.Port(rawValue: ProbeTicket.port)!, using: params)
        let tag = UUID()
        request = tag
        reply = nil
        defer { request = nil; connection.cancel() }
        connection.stateUpdateHandler = { [weak self] state in
            let success: Bool
            switch state {
            case .ready: success = true
            case .failed, .cancelled: success = false
            default: return
            }
            Task { @MainActor in
                if self?.request == tag, self?.reply == nil { self?.reply = Data([success ? 1 : 0]) }
            }
        }
        connection.start(queue: .global(qos: .userInitiated))
        try await wait(10) { self.reply != nil }
        guard reply == Data([1]) else { throw DeliveryError.rejected }
    }
    #endif

    private func owned(_ manager: NETunnelProviderManager, _ id: String) -> Bool {
        guard let config = manager.protocolConfiguration as? NETunnelProviderProtocol else { return false }
        let disabled = UserDefaults.standard.string(forKey: Self.disabledOwnerKey) == id
        guard manager.isEnabled == !disabled, let data = config.providerConfiguration, data.count == 1, let token = data["probe"] as? String,
              config.proxySettings == nil, config.passwordReference == nil, config.username == nil,
              manager.onDemandRules?.isEmpty != false else { return false }
        let current = ProbeProfile(owner: token, provider: config.providerBundleIdentifier ?? "",
                                   name: manager.localizedDescription ?? "", server: config.serverAddress ?? "",
                                   automatic: manager.isOnDemandEnabled, fullTunnel: config.includeAllNetworks)
        return current == .expected(id, provider: bundle)
    }

    private func cleanup(_ id: String, allowStop: Bool = true) async throws {
        guard owner == id else { throw ProbeError.invalidFrame }
        _ = connection.begin()
        let profiles = try await NETunnelProviderManager.loadAllFromPreferences()
        if !profiles.isEmpty {
            guard profiles.count == 1, let manager = profiles.first, owned(manager, id) else {
                throw ProbeError.invalidFrame
            }
            if manager.connection.status != .disconnected && manager.connection.status != .invalid {
                guard allowStop, UserDefaults.standard.string(forKey: Self.validationOwnerKey) != id
                else { throw DeliveryError.unavailable }
                manager.connection.stopVPNTunnel()
                try await wait(8) { manager.connection.status == .disconnected }
            }
            try await manager.loadFromPreferences()
            guard owned(manager, id), manager.connection.status == .disconnected else {
                throw ProbeError.invalidFrame
            }
            try await manager.removeFromPreferences()
            guard try await NETunnelProviderManager.loadAllFromPreferences().isEmpty else {
                throw ProbeError.invalidFrame
            }
        }
        UserDefaults.standard.removeObject(forKey: Self.ownerKey)
        UserDefaults.standard.removeObject(forKey: Self.disabledOwnerKey)
        UserDefaults.standard.removeObject(forKey: Self.validationOwnerKey)
    }

    private func wait(_ seconds: Int, until condition: () -> Bool) async throws {
        let end = ContinuousClock.now.advanced(by: .seconds(seconds))
        while !condition() {
            guard ContinuousClock.now < end else { throw ProbeError.engineFailure(-4) }
            try await Task.sleep(for: .milliseconds(100))
        }
    }

    private func connect(_ manager: NETunnelProviderManager, _ run: String,
                         _ ticket: ProbeTicket) async throws -> NETunnelProviderSession {
        phase = "reload"
        try await manager.loadFromPreferences()
        guard owner == run, owned(manager, run),
              manager.connection.status == .disconnected,
              let session = manager.connection as? NETunnelProviderSession else { throw ProbeError.invalidFrame }
        if ticket.scenario == .handoff && !path.stable(.wifi, after: 0) {
            throw ProbeError.invalidFrame
        }
        _ = try ProbeTicket(ticket.data)
        let id = UUID()
        generation = id
        counts = []
        phase = "start"
        update("Checking the remote peer", "starting")
        let compiled = try NodeCompilation.probe(ticket)
        guard let ownerID = UUID(uuidString: run) else { throw ProbeError.invalidFrame }
        let payload = ConfigDelivery.Payload(profile: ownerID, snapshot: id, revision: 1,
                                             config: compiled, ticket: ticket.data)
        let pending = try ConfigDelivery.prepare(payload, owner: ownerID, purpose: .probe)
        defer { SharedDeliveryKeys.shared.revoke(pending.id) }
        try session.startTunnel(options: ["delivery": pending.wire as NSData, "run": run as NSString,
                                          "generation": id.uuidString as NSString])
        try await wait(15) { session.status == .connected }
        return session
    }

    private func disconnect(_ manager: NETunnelProviderManager, _ run: String) async throws {
        try await manager.loadFromPreferences()
        guard owner == run, owned(manager, run) else { throw ProbeError.invalidFrame }
        generation = nil
        counts = []
        if manager.connection.status != .disconnected {
            manager.connection.stopVPNTunnel()
            try await wait(8) { manager.connection.status == .disconnected }
        }
    }

    private func verifyTCP(_ session: NETunnelProviderSession) async throws -> PumpReport {
        phase = "tcp"
        update("Verifying TCP over the tunnel", "connected")
        try await echo()
        return try await report(session)
    }

    private func report(_ session: NETunnelProviderSession) async throws -> PumpReport {
        phase = "counts"
        guard let id = generation else { throw ProbeError.invalidFrame }
        stats = nil
        let tag = UUID()
        request = tag
        defer { request = nil }
        try session.sendProviderMessage(Data(id.uuidString.utf8)) { [weak self] data in
            Task { @MainActor in
                if self?.generation == id, self?.request == tag { self?.stats = data ?? Data() }
            }
        }
        try await wait(3) { self.stats != nil }
        guard let stats, let result = try? JSONDecoder().decode(PumpReport.self, from: stats),
              result.valid(for: id), session.status == .connected else { throw ProbeError.invalidFrame }
        counts = result.counts
        return result
    }

    private func recovery(_ manager: NETunnelProviderManager, _ run: String, _ ticket: ProbeTicket,
                          _ first: PumpReport) async throws {
        phase = "outage"
        update("Testing peer loss and reconnect", phase)
        try await echo(code: 4)
        // A fresh request must actually fail. A local timeout alone does not
        // prove the remote fault. The Mac must also report a refusal.
        let refused = try await packet(Data("NRB2".utf8) + nonce(), size: 20)
        guard refused.isEmpty else { throw ProbeError.invalidFrame }
        try await disconnect(manager, run)
        try await Task.sleep(for: .seconds(3.2))
        let next = try await connect(manager, run, ticket)
        let second = try await verifyTCP(next)
        guard second.generation != first.generation else { throw ProbeError.invalidFrame }

        // No crash command in the extension. The developer tool requires an
        // explicit invocation and checks the installed process identity.
        phase = "termination"
        try? FileManager.default.removeItem(at: receiptURL)
        let arm = Data("\(second.process) \(second.generation.uuidString)".utf8)
        try arm.write(to: armURL, options: [.atomic, .completeFileProtection])
        update("Waiting for the Mac to terminate the test extension", "armed")
        try await wait(90) {
            next.status == .disconnected && (try? Data(contentsOf: self.receiptURL)) == arm
        }
        try FileManager.default.removeItem(at: armURL)
        try FileManager.default.removeItem(at: receiptURL)
        generation = nil
        let last = try await connect(manager, run, ticket)
        let third = try await verifyTCP(last)
        guard third.generation != second.generation, third.process != second.process else {
            throw ProbeError.invalidFrame
        }
        try await echo(code: 8)
    }

    private func startMonitoring() {
        let observer = NWPathMonitor()
        monitor = observer
        observer.pathUpdateHandler = { [weak self, weak observer] path in
            Task { @MainActor in
                guard let self, let observer, self.monitor === observer else { return }
                self.path.observe(online: path.status == .satisfied,
                                  wifi: path.usesInterfaceType(.wifi),
                                  cellular: path.usesInterfaceType(.cellular))
            }
        }
        observer.start(queue: .main)
    }

    private func handoff(_ manager: NETunnelProviderManager, _ run: String, _ ticket: ProbeTicket) async throws {
        phase = "wifi"
        try await wait(8) { self.path.stable(.wifi, after: 0) }
        let initial = path.revision
        update("Turn off Wi-Fi on the test phone", "awaiting-cellular")
        try await wait(90) { self.path.revision > initial && self.path.link != .wifi }
        // No LAN traffic on the cellular leg. Stop the test tunnel and wait
        // for an unambiguous, satisfied cellular path before accepting Wi-Fi.
        try await disconnect(manager, run)
        phase = "cellular"
        try await wait(25) { self.path.stable(.cellular, after: initial) }
        let mobile = path.revision
        update("Cellular path observed. Rejoin the test Wi-Fi.", "awaiting-wifi")
        phase = "return"
        try await wait(90) { self.path.stable(.wifi, after: mobile) }
        let returned = path.revision
        let session = try await connect(manager, run, ticket)
        _ = try await verifyTCP(session)
        try await echo(code: 8)
        guard path.revision == returned, path.link == .wifi else { throw ProbeError.invalidFrame }
    }

    private func protocols(_ session: NETunnelProviderSession) async throws {
        update("Testing IPv4, IPv6, UDP and DNS", "protocols")
        phase = "tcp-six"
        try await echo(ipv6: true)
        for v6 in [false, true] {
            phase = v6 ? "udp-six" : "udp-four"
            try await echo(ipv6: v6, udp: true)
            phase = v6 ? "dns-six" : "dns-four"
            let probe = DNSProbe(ipv6: v6)
            let answer = try await packet(probe.query, size: 1024, ipv6: v6, udp: true, port: 53)
            guard answer == probe.expected else { throw ProbeError.invalidFrame }
        }
        phase = "resolver"
        try await checkResolver()
        _ = try await report(session)
        try await echo(code: 8)
    }

    private func nonce() -> Data { withUnsafeBytes(of: UUID().uuid) { Data($0) } }

    private func echo(code: Int = 2, ipv6: Bool = false, udp: Bool = false) async throws {
        let token = nonce()
        let prefix = udp ? "NRU0" : "NRB\(code)"
        let expected = udp ? "NRU1" : "NRB\(code + 1)"
        let data = try await packet(Data(prefix.utf8) + token, size: 20, ipv6: ipv6, udp: udp)
        guard data == Data(expected.utf8) + token else { throw ProbeError.invalidFrame }
    }

    private func packet(_ body: Data, size: Int, ipv6: Bool = false, udp: Bool = false,
                        port: UInt16 = ProbeTicket.port) async throws -> Data {
        let params: NWParameters = udp ? .udp : .tcp
        let source = ipv6 ? ProbeTicket.local6 : ProbeTicket.local
        let destination = ipv6 ? ProbeTicket.destination6 : ProbeTicket.destination
        params.requiredLocalEndpoint = .hostPort(host: NWEndpoint.Host(source), port: .any)
        let connection = NWConnection(host: NWEndpoint.Host(destination), port: NWEndpoint.Port(rawValue: port)!,
                                      using: params)
        let tag = UUID()
        request = tag
        reply = nil
        defer { request = nil; connection.cancel() }
        connection.start(queue: .global(qos: .userInitiated))
        connection.send(content: body, completion: .contentProcessed { _ in })
        connection.receive(minimumIncompleteLength: udp ? 1 : size, maximumLength: size) { [weak self] data, _, _, _ in
            Task { @MainActor in
                if self?.request == tag { self?.reply = data ?? Data() }
            }
        }
        try await wait(8) { self.reply != nil }
        return reply ?? Data()
    }

    private func checkResolver() async throws {
        let tag = UUID()
        request = tag
        reply = nil
        defer { request = nil }
        // A fresh absolute name avoids search domains and stale DNS cache hits.
        let label = tag.uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let name = label + "." + ProbeTicket.domain + "."
        Task.detached(priority: .utility) { [weak self] in
            let valid = Self.resolve(name)
            await self?.resolverResult(valid, tag)
        }
        try await wait(10) { self.reply != nil }
        guard reply == Data([1]) else { throw ProbeError.invalidFrame }
    }

    private func resolverResult(_ valid: Bool, _ tag: UUID) {
        if request == tag { reply = Data([valid ? 1 : 0]) }
    }

    nonisolated private static func resolve(_ name: String) -> Bool {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(name, nil, &hints, &result) == 0, let result else { return false }
        defer { freeaddrinfo(result) }
        guard result.pointee.ai_family == AF_INET, let addr = result.pointee.ai_addr else { return false }
        return addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
            $0.pointee.sin_addr.s_addr == inet_addr("203.0.113.42")
        }
    }
}
#endif
