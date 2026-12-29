@preconcurrency import NetworkExtension
import OSLog
import Network

// Only an authenticated .vpn delivery can install default routes. The M0/M1
// lab sessions remain scoped to TEST-NET and have an independent expiry.
final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private static let log = Logger(subsystem: "com.claycosmos.nodalroute.ios", category: "provider")
    override init() {
        super.init()
        Self.log.notice("Packet provider initialized")
    }

    private let lifecycle = DispatchQueue(label: "NodalRoute.M0.provider")
    private var pump: PacketPump?
    private var observer: TunnelObserver?
    private var monitor: NWPathMonitor?
    private var sampling: DispatchSourceTimer?

    private func observe(_ session: UUID, engineMS: Int, settingsMS: Int) {
        observer = TunnelObserver(engineMS: engineMS, settingsMS: settingsMS)
        observer?.sample(MemorySample.current())
        let path = NWPathMonitor()
        path.pathUpdateHandler = { [weak self] value in
            guard let self, self.run == session, let b = self.pump?.bytes else { return }
            self.observer?.observe(online: value.status == .satisfied, wifi: value.usesInterfaceType(.wifi),
                                   cellular: value.usesInterfaceType(.cellular), up: b.up, down: b.down)
        }
        monitor = path
        path.start(queue: lifecycle)
        let timer = DispatchSource.makeTimerSource(queue: lifecycle)
        timer.schedule(deadline: .now() + 30, repeating: 30, leeway: .seconds(3))
        timer.setEventHandler { [weak self] in
            guard let self, self.run == session, let b = self.pump?.bytes else { return }
            self.observer?.sample(MemorySample.current())
            self.observer?.traffic(up: b.up, down: b.down, v6Up: b.v6Up, v6Down: b.v6Down)
        }
        sampling = timer
        timer.resume()
    }

    override func sleep(completionHandler: @escaping @Sendable () -> Void) {
        lifecycle.async { [weak self] in self?.observer?.sleep() }
        completionHandler()
    }

    override func wake() {
        lifecycle.async { [weak self] in self?.observer?.wake() }
    }

    private var run: UUID?
    private var live: (owner: UUID, snapshot: UUID, policy: ActivePolicy, choices: [Int]?, since: ContinuousClock.Instant)?
    private var starting: (@Sendable (Error?) -> Void)?

    private static func failure(_ code: Int) -> NSError {
        NSError(domain: "NodalRoute.M0", code: code)
    }

    override func startTunnel(options: [String: NSObject]?,
                              completionHandler: @escaping @Sendable (Error?) -> Void) {
        guard let config = protocolConfiguration as? NETunnelProviderProtocol,
              let fields = config.providerConfiguration, fields.count == 1,
              let owner = (fields["vpn"] ?? fields["probe"]) as? String,
              let ownerID = UUID(uuidString: owner), options?["run"] as? String == owner,
              let generation = options?["generation"] as? String, let session = UUID(uuidString: generation),
              let wire = options?["delivery"] as? Data
        else { completionHandler(Self.failure(1)); return }

        let vpn = fields["vpn"] != nil
        let selected = options?["selected"] as? Bool == true
        #if NR_STORE
        guard vpn && !selected else { completionHandler(Self.failure(1)); return }
        #endif
        lifecycle.async {
            guard self.run == nil else { completionHandler(Self.failure(2)); return }
            self.run = session
            self.starting = completionHandler
            do {
                // The options flag only selects a decoder. The authenticated
                // purpose and generation authorize the exact operation.
                let started = DispatchTime.now().uptimeNanoseconds
                let active: PacketPump
                let remote: String
                let scenario: ProbeTicket.Scenario
                var snapshot: UUID?
                var policy: ActivePolicy?
                var resolver: ResolverEndpoint?
                var choices: [Int]?
                if vpn || selected {
                    let compiled: Data
                    if vpn {
                        let payload = try ConfigDelivery.vpn(wire, owner: ownerID, generation: session)
                        compiled = payload.config
                        snapshot = payload.snapshot
                        choices = payload.choices
                        resolver = payload.resolver
                    } else {
                        compiled = try ConfigDelivery.selected(wire, owner: ownerID, generation: session)
                    }
                    struct Target: Decodable {
                        struct Node: Decodable { let server: String }
                        struct Plan: Decodable {
                            struct Rule: Decodable { let outbound: String? }
                            let mode: RoutingMode
                            let dns: TunnelDNS
                            let rules: [Rule]
                        }
                        let nr_policy: Plan?
                        let outbounds: [Node]
                    }
                    let parsed = try JSONDecoder().decode(Target.self, from: compiled)
                    guard let address = parsed.outbounds.first?.server else { throw DeliveryError.invalid }
                    if vpn {
                        guard let plan = parsed.nr_policy else { throw DeliveryError.invalid }
                        try plan.dns.validate(resolver, direct: plan.rules.contains { $0.outbound == "direct" })
                        policy = ActivePolicy(mode: plan.mode, dns: plan.dns, count: plan.rules.count,
                                              direct: plan.rules.contains { $0.outbound == "direct" })
                    }
                    remote = address
                    scenario = .smoke
                    active = try PacketPump(selected: compiled, vpn: vpn)
                } else {
                    let (ticket, compiled) = try ConfigDelivery.probe(wire, owner: ownerID, generation: session)
                    remote = ticket.server
                    scenario = ticket.scenario
                    active = try PacketPump(ticket: ticket, compiled: compiled)
                }
                let built = DispatchTime.now().uptimeNanoseconds
                self.pump = active
                let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remote)
                let ipv4 = NEIPv4Settings(addresses: [ProbeTicket.local], subnetMasks: ["255.255.255.255"])
                ipv4.includedRoutes = [NEIPv4Route(destinationAddress: ProbeTicket.destination,
                                                    subnetMask: "255.255.255.255")]
                settings.ipv4Settings = ipv4
                if vpn {
                    ipv4.includedRoutes = [NEIPv4Route.default()]
                    let ipv6 = NEIPv6Settings(addresses: [ProbeTicket.local6], networkPrefixLengths: [128])
                    ipv6.includedRoutes = [NEIPv6Route.default()]
                    settings.ipv6Settings = ipv6
                    guard let policy else { throw DeliveryError.invalid }
                    let dns: NEDNSSettings
                    if let resolver {
                        switch policy.dns {
                        case .dot:
                            let tls = NEDNSOverTLSSettings(servers: resolver.servers)
                            tls.serverName = resolver.endpoint
                            dns = tls
                        case .doh:
                            guard let url = URL(string: resolver.endpoint) else { throw DeliveryError.invalid }
                            let https = NEDNSOverHTTPSSettings(servers: resolver.servers)
                            https.serverURL = url
                            dns = https
                        case .custom: dns = NEDNSSettings(servers: resolver.servers)
                        default: throw DeliveryError.invalid
                        }
                    } else { dns = NEDNSSettings(servers: policy.dns.servers) }
                    dns.matchDomains = [""]
                    settings.dnsSettings = dns
                } else if scenario == .protocols {
                    let ipv6 = NEIPv6Settings(addresses: [ProbeTicket.local6], networkPrefixLengths: [128])
                    ipv6.includedRoutes = [NEIPv6Route(destinationAddress: ProbeTicket.destination6,
                                                       networkPrefixLength: 128)]
                    settings.ipv6Settings = ipv6
                    let dns = NEDNSSettings(servers: [ProbeTicket.destination])
                    dns.matchDomains = [ProbeTicket.domain]
                    dns.matchDomainsNoSearch = true
                    settings.dnsSettings = dns
                }
                settings.mtu = 1280
                // Only the provider owns the pending pump. A missing or late
                // settings callback must not extend its life after end().
                self.setTunnelNetworkSettings(settings) { [weak self = self, weak active, snapshot, policy, choices] error in
                    guard let self, let active else { return }
                    self.lifecycle.async {
                        guard self.pump === active, self.starting != nil else { return }
                        guard error == nil else { self.end(Self.failure(4)); return }
                        do {
                            try active.start(self.packetFlow) { [weak self = self, weak active = active] _ in
                                guard let self, let active else { return }
                                self.lifecycle.async {
                                    if self.pump === active { self.end(Self.failure(5)) }
                                }
                            }
                            if let snapshot, let policy {
                                self.live = (ownerID, snapshot, policy, choices, .now)
                                self.observe(session, engineMS: Int((built - started) / 1_000_000),
                                             settingsMS: Int((DispatchTime.now().uptimeNanoseconds - built) / 1_000_000))
                            }
                            let finish = self.starting
                            self.starting = nil
                            finish?(nil)
                        } catch { self.end(Self.failure(5)) }
                    }
                }
                // Also cover a lost settings completion or a vanished host.
                self.lifecycle.asyncAfter(deadline: .now() + (scenario == .smoke ? 30 : 150)) { [weak self = self, weak active = active] in
                    guard let self, let active, self.pump === active else { return }
                    guard !vpn || self.starting != nil else { return }
                    self.end(Self.failure(6))
                }
            } catch { self.end(Self.failure(3)) }
        }
    }

    private func end(_ error: Error?) {
        let finish = starting
        starting = nil
        run = nil
        live = nil
        sampling?.cancel()
        sampling = nil
        monitor?.cancel()
        monitor = nil
        observer = nil
        let active = pump
        pump = nil
        try? active?.stop()
        if let finish {
            finish(error ?? Self.failure(7))
        } else if let error, active != nil {
            cancelTunnelWithError(error)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason,
                             completionHandler: @escaping @Sendable () -> Void) {
        lifecycle.async {
            self.end(nil)
            completionHandler()
        }
    }

    override func handleAppMessage(_ messageData: Data,
                                   completionHandler: (@Sendable (Data?) -> Void)? = nil) {
        // Deliberately independent of the lifecycle queue and of the
        // availability of protocolConfiguration on a cold provider.
        if let hello = DeliveryHello.reply(to: messageData) {
            Self.log.notice("Provider received liveness request")
            guard let completionHandler else {
                Self.log.notice("Provider liveness callback missing")
                return
            }
            completionHandler(hello)
            Self.log.notice("Provider invoked liveness callback")
            return
        }
        lifecycle.async {
            if self.run == nil, self.starting == nil, self.pump == nil,
               let config = self.protocolConfiguration as? NETunnelProviderProtocol,
               let fields = config.providerConfiguration, fields.count == 1,
               let value = (fields["vpn"] ?? fields["probe"]) as? String,
               let owner = UUID(uuidString: value) {
                let receipt = try? ConfigDelivery.validate(messageData, owner: owner)
                completionHandler?(receipt)
                return
            }
            if let live = self.live, let run = self.run, let pump = self.pump {
                guard messageData.count <= 512,
                      let query = try? JSONDecoder().decode(VPNQuery.self, from: messageData),
                      query.owner == live.owner, query.generation == run else { completionHandler?(nil); return }
                let bytes = pump.bytes
                self.observer?.traffic(up: bytes.up, down: bytes.down, v6Up: bytes.v6Up, v6Down: bytes.v6Down)
                let duration = live.since.duration(to: .now).components
                let elapsed = Double(duration.seconds) + Double(duration.attoseconds) / 1e18
                let report = VPNReport(query: query, snapshot: live.snapshot, elapsed: elapsed,
                                       up: bytes.up, down: bytes.down, policy: live.policy, choices: live.choices,
                                       dnsPackets: DNSPackets(sent: bytes.port53Up, received: bytes.port53Down),
                                       memory: MemorySample.current(), health: self.observer?.health, hits: pump.ruleHits)
                completionHandler?(try? JSONEncoder().encode(report))
                return
            }
            guard let run = self.run, messageData == Data(run.uuidString.utf8), self.starting == nil,
                  let pump = self.pump else { completionHandler?(nil); return }
            let report = PumpReport(generation: run, process: ProcessInfo.processInfo.processIdentifier,
                                    counts: pump.counts)
            completionHandler?(try? JSONEncoder().encode(report))
        }
    }
}
