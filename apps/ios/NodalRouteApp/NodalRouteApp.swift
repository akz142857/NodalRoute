import SwiftUI
import BackgroundTasks

@main
struct NodalRouteApp: App {
    var body: some Scene {
        WindowGroup {
            #if NR_STORE
            StoreRoot()
            #elseif DEBUG && !targetEnvironment(simulator)
            if let value = ProcessInfo.processInfo.environment["NR_DELIVERY_CHECK"], let id = UUID(uuidString: value) {
                DeliveryCheckView(id: id)
            } else {
                ProfileList()
            }
            #else
            ProfileList()
            #endif
        }
        .backgroundTask(.appRefresh(ProfileRefresh.identifier)) {
            await ProfileRefresh.run()
        }
    }
}

@MainActor
enum ProfileRefresh {
    static let identifier = (Bundle.main.bundleIdentifier ?? "NodalRoute") + ".refresh"
    static let preference = "subscription.background.enabled"

    @discardableResult
    static func schedule(_ date: Date?) -> Bool {
        BGTaskScheduler.shared.cancel(taskRequestWithIdentifier: identifier)
        guard UserDefaults.standard.bool(forKey: preference), let date else { return true }
        let request = BGAppRefreshTaskRequest(identifier: identifier)
        request.earliestBeginDate = max(date, Date().addingTimeInterval(900))
        do { try BGTaskScheduler.shared.submit(request); return true }
        catch { return false }
    }

    private static func permitted() async throws {
        try Task.checkCancellation()
        guard UIApplication.shared.applicationState == .background,
              UserDefaults.standard.bool(forKey: preference) else { throw CancellationError() }
        let backend = SystemVPN()
        guard backend.run == nil, [.absent, .disconnected, .disabled].contains(try await backend.inspect())
        else { throw CancellationError() }
        try Task.checkCancellation()
    }

    static func run() async {
        guard UserDefaults.standard.bool(forKey: preference) else { return }
        schedule(Date().addingTimeInterval(3600))
        do {
            try await permitted()
            let store = ProfileStore.shared
            guard let token = try await store.profileDirectory()?.token else { schedule(nil); return }
            let summary = try await store.refreshIfDue(expected: token) { url in
                try await permitted()
                let body = try await SubscriptionClient.fetch(url)
                try await permitted()
                return body
            }
            let next: ProfileSummary
            if let summary { next = summary }
            else { next = try await store.currentSummary(expected: token) }
            schedule(next.nextRefresh)
        } catch { /* The bounded retry was submitted before the first suspension. */ }
    }
}

#if !NR_STORE
struct DiagnosticsView<Checks: View>: View {
    @ObservedObject var probe: DeviceProbe
    @ViewBuilder let checks: () -> Checks
    @Environment(\.dismiss) private var dismiss
    private enum Result: Equatable {
        case checking, passed(Int), failed, missingExtension

        var title: LocalizedStringKey {
            switch self {
            case .checking: "Checking the packet channel…"
            case .passed: "Offline check passed"
            case .failed: "Packet check failed"
            case .missingExtension: "Extension missing"
            }
        }

        var detail: LocalizedStringKey {
            switch self {
            case .checking: "Sending test packets through the local engine."
            case .passed(let count): "Verified \(count) replies in one session."
            case .failed: "The local engine failed to return valid replies. Retry the check or rebuild the mobile library."
            case .missingExtension: "Rebuild the app with the Packet Tunnel target embedded."
            }
        }
    }

    @State private var result = Result.checking
    @State private var attempt = 0
    private let embedded: Bool = {
        guard let url = Bundle.main.builtInPlugInsURL?.appendingPathComponent("PacketTunnel.appex"),
              let plugin = Bundle(url: url),
              plugin.bundleIdentifier == Bundle.main.bundleIdentifier.map({ $0 + ".PacketTunnel" }),
              let info = plugin.infoDictionary?["NSExtension"] as? [String: String]
        else { return false }
        return info["NSExtensionPointIdentifier"] == "com.apple.networkextension.packet-tunnel" &&
            info["NSExtensionPrincipalClass"] == "PacketTunnel.PacketTunnelProvider"
    }()

    var body: some View {
        NavigationStack {
            List {
                Section {
                    VStack(spacing: 10) {
                        if let path = Bundle.main.path(forResource: "icon", ofType: "png"),
                           let logo = UIImage(contentsOfFile: path) {
                            Image(uiImage: logo)
                                .resizable().scaledToFit()
                                .frame(width: 86, height: 86)
                                .accessibilityHidden(true)
                        }
                        Text(result.title).font(.title2.bold())
                        Text(result.detail).foregroundStyle(.secondary)
                    }
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: .infinity)
                    .listRowBackground(Color.clear)
                }
                checks()
                Section {
                    Text(probe.message)
                    if probe.counts.count == 2 {
                        LabeledContent("Packets read / written", value: "\(probe.counts[0]) / \(probe.counts[1])")
                    }
                    if probe.running {
                        ProgressView()
                    } else if probe.ready {
                        Button { Task { await probe.run() } } label: {
                            Text(probe.needsCleanup ? "Remove test profile" : "Run device test")
                        }
                        .disabled(result == .checking)
                    } else {
                        Button("Check for a new ticket") { probe.refresh() }
                    }
                } header: {
                    switch probe.scenario {
                    case .smoke: Text("M0-B · Shadowsocks 2022 TCP")
                    case .recovery: Text("M0-B · Recovery")
                    case .protocols: Text("M0-B · Dual stack")
                    case .handoff: Text("M0-B · Network changes")
                    }
                } footer: {
                    switch probe.scenario {
                    case .smoke:
                        Text("Disconnect other VPNs first. This test temporarily routes 192.0.2.42 only and removes its profile afterwards.")
                    case .protocols:
                        Text("Use an isolated phone. Only the two test IPs and DNS for m0b.test use the tunnel.")
                    case .recovery:
                        Text("Use an isolated phone. The test interrupts the peer and waits for the Mac to stop the test extension.")
                    case .handoff:
                        Text("Use an isolated phone. This manual test interrupts Wi-Fi. Cellular data transfer is not tested.")
                    }
                }
                Section {
                    LabeledContent("Packet Tunnel") {
                        Text(embedded ? "Embedded" : "Missing")
                    }
                    LabeledContent("IP versions", value: "IPv4 + IPv6")
                    LabeledContent("Interface") { Text("In-memory TUN") }
                } header: {
                    Text("Local components")
                } footer: {
                    Text("The offline check uses synthetic packets only. It doesn’t start a VPN or change network settings.")
                }
                Section {
                    Button {
                        result = .checking
                        attempt += 1
                    } label: {
                        HStack {
                            if result == .checking { ProgressView() }
                            Text(result == .checking ? "Checking…" : "Run again").bold()
                        }
                        .frame(maxWidth: .infinity, minHeight: 36)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Color(red: 0.78, green: 0.24, blue: 0.09))
                    .disabled(result == .checking || probe.running)
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                }
            }
            .navigationTitle("Diagnostics")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) {
                Button("Done") { dismiss() }.disabled(probe.running)
            } }
            .interactiveDismissDisabled(probe.running)
            .onAppear { probe.refresh() }
            .task(id: attempt) {
                guard embedded else { result = .missingExtension; return }
                let count = await Task.detached(priority: .userInitiated) {
                    try? OfflineCheck.run(rounds: 128)
                }.value
                if !Task.isCancelled { result = count.map(Result.passed) ?? .failed }
            }
        }
    }
}

#if DEBUG && !targetEnvironment(simulator)
private struct DeliveryCheckView: View {
    let id: UUID
    @StateObject private var probe = DeviceProbe()

    var body: some View {
        VStack(spacing: 16) {
            Text("NodalRoute · M1").font(.title.bold())
            Text("Verify in extension").font(.headline)
            Text(probe.message)
            if probe.running { ProgressView() }
            else if probe.needsCleanup {
                Button("Remove test profile") { Task { await probe.run() } }
            }
        }
        .padding()
        .task { await probe.runDeliveryFixture(id) }
    }
}
#endif
#endif
