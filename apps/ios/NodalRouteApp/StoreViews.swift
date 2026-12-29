#if NR_STORE
import SwiftUI
import StoreKit
import UniformTypeIdentifiers

struct StoreRoot: View {
    @AppStorage("privacy.read.revision") private var revision = 0
    @Environment(\.scenePhase) private var phase
    private static let current = 1

    var body: some View {
        if revision == Self.current {
            ProfileList()
                .task { await PurchaseAccess.shared.monitor() }
                .task(id: phase) { if phase == .active { await PurchaseAccess.shared.refresh() } }
        } else {
            NavigationStack {
                ScrollView {
                    VStack(alignment: .leading, spacing: 24) {
                        RouteLogo().frame(width: 76, height: 76)
                        Text("Your network, your routes").font(.largeTitle.bold())
                        Text("Bring your own nodes. Preview rules for free and unlock VPN connections with a single purchase.")
                            .foregroundStyle(.secondary)
                        DisclosureContent()
                        NavigationLink { PrivacyDetails() } label: {
                            Label("Privacy and data use", systemImage: "hand.raised")
                        }
                        Button { revision = Self.current } label: {
                            Text("Continue to NodalRoute").font(.headline).frame(maxWidth: .infinity, minHeight: 36)
                        }.buttonStyle(.borderedProminent).accessibilityIdentifier("privacy.continue")
                    }.padding(24).frame(maxWidth: 600)
                }.navigationTitle("NodalRoute").navigationBarTitleDisplayMode(.inline)
            }.tint(.routeAccent)
        }
    }
}

private struct DisclosureContent: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            row("lock.shield", "Stored on your iPhone", "Profiles, credentials and test history are encrypted locally. We collect no traffic logs, sell no data and share no user data with third parties.")
            row("network", "Connections you choose", "Updates contact your sources. Tests and startup contact your nodes and www.apple.com. Nodes and DNS providers can see requests they handle. Direct rules bypass nodes.")
            row("person.crop.circle", "No NodalRoute account", "Apple handles payment. We check purchase status on this device. Diagnostics and backups leave the app only when you export them.")
        }
    }

    private func row(_ symbol: String, _ title: LocalizedStringKey, _ detail: LocalizedStringResource) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Label(title, systemImage: symbol).font(.headline)
            Text(verbatim: String(localized: detail)).font(.subheadline).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }.accessibilityElement(children: .combine)
    }
}

struct PrivacyDetails: View {
    var body: some View {
        List {
            Section { DisclosureContent().padding(.vertical, 6) }
            Section("Network visibility") {
                Text("Your providers receive the network information needed for their services, including your IP address. Device DNS may resolve node names at startup. Some traffic can leave the tunnel during interruptions.")
                Text("We do not operate relay servers or use advertising, tracking or analytics SDKs. Review the policies of the providers you select.")
            }
            Section("Your controls") {
                Text("Turn off automatic checks in subscription and rule settings. Disconnect before deleting a profile. Delete exported files separately. Remove the VPN configuration in iOS Settings.")
                Text("Backups contain credentials. Share only a redacted report after reviewing it.")
            }
        }.navigationTitle("Privacy and data use").navigationBarTitleDisplayMode(.inline)
    }
}

struct RoutePreview: View {
    @State private var block = true
    private var decision: String? {
        let rules = block ? [MobileRule(value: "example.test")] : []
        return try? RoutePolicy(mode: .rule, rules: rules)
            .predict(LabQuery(target: "media.example.test", port: 443, network: .tcp)).action
    }
    var body: some View {
        List {
            Section {
                LabeledContent("Sample destination", value: "media.example.test")
                LabeledContent("Transport", value: "TCP · 443")
                Toggle("Block example.test and subdomains", isOn: $block)
            } footer: { Text("Try a sample rule without a subscription. No packets are sent and nothing is saved.") }
            Section("Predicted route") {
                switch decision {
                case "block": Label("Blocked by the domain rule", systemImage: "hand.raised.fill")
                case "proxy": Label("Default proxy route", systemImage: "arrow.triangle.branch")
                default: Label("Preview unavailable. Try again later.", systemImage: "exclamationmark.triangle")
                }
            }
        }.navigationTitle("Try Rule Lab")
    }
}

struct UnlockView: View {
    @ObservedObject private var access = PurchaseAccess.shared

    var body: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: 10) {
                    Image(systemName: "lock.shield.fill").font(.largeTitle).foregroundStyle(Color.routeAccent)
                    Text("VPN connections").font(.title.bold())
                    Text("One purchase unlocks connections and reconnections on this Apple Account. Nodes and subscriptions are not included.")
                }.padding(.vertical, 8)
                if access.permitsStart {
                    Label("Unlocked", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
                } else if access.busy {
                    ProgressView("Checking the App Store…")
                } else if access.state == .unverified {
                    Text("Purchase could not be verified. Restore purchases or try again later. Any active tunnel is unchanged.")
                } else if let product = access.product, access.notice != .pending {
                    Button { Task { await access.buy() } } label: {
                        HStack {
                            Text("Unlock once")
                            Spacer()
                            Text(verbatim: product.displayPrice)
                        }.frame(minHeight: 32)
                    }.buttonStyle(.borderedProminent).accessibilityIdentifier("purchase.buy")
                }
                if !access.permitsStart && !access.busy {
                    if let notice = access.notice { Text(message(notice)).foregroundStyle(.secondary) }
                    if access.product == nil || access.state == .unverified || access.notice == .pending {
                        Button("Check again") { Task { await access.loadProduct() } }
                    }
                    Button("Restore purchases") { Task { await access.restore() } }
                        .accessibilityIdentifier("purchase.restore")
                }
            } footer: {
                Text("Local import, backups and Rule Lab remain available without a purchase. You can always disconnect an existing tunnel.")
            }
            Section { NavigationLink("Privacy and data use") { PrivacyDetails() } }
        }
        .navigationTitle("One-time unlock").navigationBarTitleDisplayMode(.inline)
        .task { await access.loadProduct() }
    }

    private func message(_ notice: PurchaseAccess.Notice) -> LocalizedStringKey {
        switch notice {
        case .cancelled: "Purchase cancelled. You can try again."
        case .pending: "Waiting for purchase approval. Check again after approval."
        case .unavailable: "This product is unavailable. Check your App Store connection and try again."
        case .failed: "The App Store could not complete this request. Try again later."
        case .noPurchase: "No active purchase found for this Apple Account."
        case .revoked: "Access is no longer active. Existing tunnels are unchanged."
        }
    }
}

private struct XraySource: Transferable {
    let url: URL

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(exportedContentType: .zip) { source in
            SentTransferredFile(source.url)
        }
    }
}

struct SupportView: View {
    var body: some View {
        List {
            Section("Connection help") {
                Text("Check profile compatibility and test the selected node. If VPN approval was declined, review iOS Settings. Never replace another active VPN without permission.")
                Text("For a failed update, keep the last working version. Review connection status before retrying.")
            }
            Section {
                NavigationLink("One-time unlock") { UnlockView() }
                NavigationLink("Privacy and data use") { PrivacyDetails() }
            }
            Section("Open source software") {
                if let archive = Bundle.main.url(forResource: "Xray-MPL", withExtension: "zip") {
                    Text("This app includes modified Xray-core under MPL 2.0. Save the source archive to Files or share it offline.")
                    ShareLink(item: XraySource(url: archive), preview: SharePreview(Text(verbatim: "Xray-MPL.zip"))) {
                        Label("Share Xray source code", systemImage: "square.and.arrow.up")
                    }.accessibilityIdentifier("licenses.xray")
                } else {
                    Text("This independent app uses components licensed under the GNU GPL. See the notices for copyright, changes and terms.")
                    if let source {
                        Link("Source code and build instructions", destination: source)
                    } else {
                        Text("Local build. No public source download has been configured.")
                            .foregroundStyle(.secondary)
                    }
                }
                NavigationLink("Third-party notices") {
                    ScrollView {
                        Text(verbatim: notices).font(.footnote).textSelection(.enabled).padding()
                    }.navigationTitle("Third-party notices")
                }
            }
        }.navigationTitle("Help and licenses")
    }
    private var source: URL? {
        guard let file = Bundle.main.url(forResource: "SourceOffer", withExtension: "txt"),
              let raw = try? String(contentsOf: file, encoding: .utf8),
              let url = URL(string: raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              url.scheme == "https", url.host != nil, url.user == nil, url.password == nil,
              url.query == nil, url.fragment == nil else { return nil }
        return url
    }

    private var notices: String {
        guard let file = Bundle.main.url(forResource: "ThirdPartyNotices", withExtension: "txt"),
              let value = try? String(contentsOf: file, encoding: .utf8) else {
            return String(localized: "License information unavailable in this build.")
        }
        return value
    }
}
#endif
