import SwiftUI

extension VPNFailure {
    var message: LocalizedStringKey {
        switch self {
        case .access: "Check your purchase before starting a new connection. You can still disconnect."
        case .selection: "No usable group member. Check the group and test its nodes before retrying."
        case .configuration: "Could not validate the routing configuration. Check the groups and rules."
        case .receipt: "No response during offline verification. Unlock your device and retry when no other VPN is needed."
        case .timeout: "Tunnel startup timed out. Check your connection and test the default route."
        case .ownership: "Cannot verify the NodalRoute VPN. Check VPN settings before retrying."
        case .authorization: "VPN setup was not approved. Allow the configuration when you are ready."
        case .delivery: "The extension did not verify this profile. Unlock the device and retry."
        case .startup: "Could not start the tunnel. Check the node and network, then retry."
        case .interrupted: "The tunnel stopped outside the app. Check your VPN selection before reconnecting."
        case .unresponsive: "The extension is not responding. Live traffic is unavailable."
        case .cleanup: "Could not confirm the previous operation finished. Check VPN settings and retry."
        case .changed: "The selected profile changed. Review the node and try again."
        }
    }
}

struct VPNPrompt: Identifiable {
    let id = UUID()
    let token: UUID
    let snapshot: UUID
    let reconnect: Bool
}

struct VPNPanel: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    private var row: AnyLayout {
        typeSize.isAccessibilitySize ? AnyLayout(VStackLayout(alignment: .leading, spacing: 10))
                                     : AnyLayout(HStackLayout(spacing: 12))
    }
    #if NR_STORE
    @ObservedObject private var access = PurchaseAccess.shared
    private var permitted: Bool { access.permitsStart }
    #else
    private let permitted = true
    #endif
    @ObservedObject var vpn: VPNController
    let profile: ProfileSummary?
    @Binding var prompt: VPNPrompt?

    private var title: LocalizedStringKey { vpn.stage.title }

    private var changed: Bool {
        vpn.runningSnapshot != nil && vpn.runningSnapshot != profile?.snapshotID
    }

    private func request(_ profile: ProfileSummary, reconnect: Bool) {
        prompt = VPNPrompt(token: profile.id, snapshot: profile.snapshotID, reconnect: reconnect)
    }

    var body: some View {
        Section {
            VStack(alignment: .leading, spacing: 14) {
                row {
                    Image(systemName: vpn.stage == .online ? "lock.fill" : "network")
                        .accessibilityHidden(true)
                        .foregroundStyle(vpn.stage == .online ? Color.green : Color.secondary)
                    Text(title).font(.headline).accessibilityAddTraits(.isHeader).accessibilityIdentifier("vpn.status")
                    if !typeSize.isAccessibilitySize { Spacer() }
                    if let metrics = vpn.metrics {
                        Text(Duration.seconds(metrics.seconds).formatted(.time(pattern: .hourMinuteSecond)))
                            .font(.subheadline.monospacedDigit()).foregroundStyle(.secondary)
                            .accessibilityLabel("Connection duration")
                            .accessibilityValue(Duration.seconds(metrics.seconds).formatted())
                            .accessibilityIdentifier("vpn.duration")
                    } else if vpn.busy || vpn.stage == .checking || vpn.stage == .reconnecting || vpn.stage == .stopping {
                        ProgressView().accessibilityLabel(title)
                    }
                }
                if let metrics = vpn.metrics {
                    Divider()
                    row {
                        traffic("Upload", "arrow.up", metrics.uploadRate, metrics.up)
                        traffic("Download", "arrow.down", metrics.downloadRate, metrics.down)
                    }
                }
                if vpn.busy, let profile, profile.policy.required.contains(where: { $0.strategy != .manual }),
                   vpn.stage == .starting || vpn.stage == .reconnecting {
                    Text("Testing group members and verifying the route…").font(.footnote)
                }
                if let issue = vpn.switchFailure, vpn.stage == .online {
                    Label("Switch cancelled. The previous session is still active.", systemImage: "shield")
                    Text(issue.message).font(.footnote)
                }
                if let problem = vpn.problem {
                    Label(problem.message, systemImage: "exclamationmark.triangle")
                        .font(.subheadline).foregroundStyle(.secondary)
                }
                if changed && vpn.canStop && profile != nil {
                    Text("The active tunnel uses an earlier selection. Reconnect to apply this node.")
                        .font(.subheadline).foregroundStyle(.secondary)
                }
                #if NR_STORE
                if !permitted && (vpn.canConnect || vpn.canStop) {
                    NavigationLink { UnlockView() } label: {
                        Label("One-time unlock", systemImage: "lock")
                    }.accessibilityIdentifier("vpn.unlock")
                }
                #endif
                if permitted, vpn.canConnect, let profile {
                    Button {
                        request(profile, reconnect: false)
                    } label: {
                        Label(vpn.problem == nil ? "Connect" : "Retry connection", systemImage: "power")
                            .frame(maxWidth: .infinity).frame(minHeight: 32)
                    }
                    .buttonStyle(.borderedProminent).accessibilityIdentifier("vpn.connect")
                } else if vpn.canStop {
                    row {
                        Button(role: .destructive) {
                            Task { await vpn.disconnect() }
                        } label: {
                            Label("Disconnect", systemImage: "power").frame(maxWidth: .infinity, minHeight: 32)
                        }.buttonStyle(.bordered).accessibilityIdentifier("vpn.disconnect")
                        if permitted, let profile, vpn.stage != .blocked || vpn.problem == .unresponsive {
                            Button { request(profile, reconnect: true) } label: {
                                Label("Reconnect", systemImage: "arrow.clockwise").frame(maxWidth: .infinity, minHeight: 32)
                            }.buttonStyle(.bordered).accessibilityIdentifier("vpn.reconnect")
                        }
                    }
                }
                if vpn.stage == .blocked {
                    Button("Check again") { Task { await vpn.refresh() } }.buttonStyle(.borderless)
                }
            }.padding(.vertical, 6)
        }
    }

    private func traffic(_ label: LocalizedStringKey, _ icon: String, _ rate: Double?, _ bytes: UInt64) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Label(label, systemImage: icon).font(.caption).foregroundStyle(.secondary)
            if let rate {
                Text("\(format(rate))/s").font(.headline).monospacedDigit()
            } else { Text(verbatim: "—").font(.headline) }
            Text(format(Double(bytes))).font(.caption).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    private func format(_ bytes: Double) -> String {
        Int64(min(bytes, 9e18)).formatted(.byteCount(style: .file, allowedUnits: [.bytes, .kb, .mb, .gb, .tb]))
    }
}

extension VPNController.Stage {
    var title: LocalizedStringKey {
        switch self {
        case .checking: "Checking VPN…"
        case .idle: "Disconnected"
        case .starting: "Connecting"
        case .online: "Tunnel connected"
        case .stopping: "Disconnecting"
        case .reconnecting: "Reconnecting"
        case .blocked: "Check VPN status"
        case .unavailable: "VPN unavailable in Simulator"
        }
    }

}
