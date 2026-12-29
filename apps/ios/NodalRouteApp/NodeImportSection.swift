import SwiftUI
import NetworkExtension
import UniformTypeIdentifiers

extension NodeError {
    var message: LocalizedStringKey {
        switch self {
        case .invalid: "Check the address, port and credentials. Use UTF-8 text."
        case .unsupported: "Use Shadowsocks, Trojan, VLESS, VMess or Hysteria2. Check TLS, transport and authentication options."
        case .limit: "Choose a smaller list (up to 256 KiB and 128 nodes)."
        case .kernel: "The engine rejected this configuration. Check the protocol and credentials."
        case .file: "Couldn’t read the file. Download it to Files and try again."
        }
    }
}

struct ProfileList: View {
    @StateObject private var probe = DeviceProbe()
    @StateObject private var vpn = VPNController(backend: SystemVPN())
    @State private var vpnPrompt: VPNPrompt?
    @State private var subscription: SubscriptionRequest?
    @State private var managing = false
    @State private var routing: ProfileSummary?
    @State private var editingName = false
    @State private var name = ""
    @State private var replacing = false
    @State private var fileToken: UUID?
    @State private var local: LocalRequest?
    @State private var delivered = false
    @State private var confirmingDelivery = false
    @State private var confirmingEnabledCheck = false
    @State private var confirmingTunnel = false
    @State private var canRetryEnabled = false
    @State private var testing = false
    @State private var imported: ProfileSummary?
    @State private var loaded = false
    @State private var blocked = false
    @State private var damaged: ProfileDirectory?
    @State private var confirmingClear = false
    @State private var confirmingRollback = false
    @State private var editToken: UUID?
    @State private var choosingFile = false
    @State private var busy = false
    @State private var failure: LocalizedStringKey?
    @Environment(\.scenePhase) private var scene

    private enum Page: Hashable { case overview, nodes, activity, settings }
    @State private var tab = Page.overview
    @State private var autoChecking = false
    @State private var autoProblem = false
    @AppStorage(ProfileRefresh.preference) private var backgroundRefresh = false
    @State private var schedulingFailed = false
    @State private var diagnostics = false
    @State private var backup: BackupOperation?

    private func chooseFile(replace: Bool) {
        fileToken = imported?.id
        replacing = replace
        choosingFile = true
    }

    @ViewBuilder private var addActions: some View {
        Button { local = LocalRequest(token: imported?.id, intent: .create) } label: {
            Label("Add node manually", systemImage: "square.and.pencil")
        }.accessibilityIdentifier("local.create")
        Button {
            subscription = SubscriptionRequest(token: imported?.id, updating: false)
        } label: { Label("Add subscription", systemImage: "link.badge.plus") }
        Button { chooseFile(replace: false) } label: {
            Label("Import new profile", systemImage: "doc.badge.plus")
        }
        PasteButton(payloadType: String.self) { items in
            guard items.count == 1, let text = items.first else { failure = NodeError.invalid.message; return }
            guard text.utf8.count <= NodeCompilation.limit else { failure = NodeError.limit.message; return }
            let address = text.trimmingCharacters(in: .whitespacesAndNewlines)
            if address.lowercased().hasPrefix("https://") || address.lowercased().hasPrefix("http://") {
                guard (try? SubscriptionSource.validatedURL(address)) != nil else {
                    failure = "Enter a valid HTTPS link without a username, password or fragment."
                    return
                }
                subscription = SubscriptionRequest(token: imported?.id, updating: false, address: address)
            } else {
                local = LocalRequest(token: imported?.id, intent: .source(.text(Data(text.utf8)), replacing: false))
            }
        }
    }

    @ViewBuilder private var profilePicker: some View {
        if let directory = imported?.directory ?? damaged {
            Picker("Profile", selection: Binding(get: { directory.active }, set: { perform(.activate($0)) })) {
                ForEach(directory.choices) { choice in
                    Text(verbatim: choice.name).tag(choice.id)
                }
            }
            .privacySensitive().redacted(reason: scene == .active ? [] : .privacy)
        }
    }

    private func routingButton(_ profile: ProfileSummary) -> some View {
        Button { routing = profile } label: {
            LabeledContent {
                HStack(spacing: 6) {
                    Text(profile.policy.mode.title)
                    Text(verbatim: "· " + profile.policy.dns.name)
                    Image(systemName: "chevron.right").font(.caption.bold())
                }.foregroundStyle(.secondary)
            } label: {
                Label("Routing and DNS", systemImage: "arrow.triangle.branch")
            }
        }.accessibilityIdentifier("profile.routing")
    }

    @ViewBuilder private var notices: some View {
        if busy {
            if testing { ProgressView("Testing selected node…") }
            else { ProgressView("Loading configuration…") }
        }
        if imported?.metadataDamaged == true {
            Label("Some local preferences were lost. Automatic checks are paused. Review and save Routing and DNS to reset preferences.", systemImage: "exclamationmark.triangle")
            if let profile = imported {
                Button("Review routing settings") { routing = profile }
            }
        }
        if let profile = imported, profile.policy.mode == .rule,
           profile.ruleChecks.values.contains(where: { $0.pending != nil }) {
            Button { routing = profile } label: {
                Label("Rule set changes to review", systemImage: "list.bullet.rectangle")
            }
        }
        if autoChecking { ProgressView("Checking for updates…") }
        if autoProblem { Label("Couldn’t check for updates. Retry when unlocked.", systemImage: "exclamationmark.circle") }
        if let failure { Label(failure, systemImage: "exclamationmark.triangle") }
        if blocked {
            profilePicker
            Button("Retry loading") { perform(.restore) }
            if damaged != nil { Button("Delete this profile", role: .destructive) { editToken = damaged?.token; confirmingClear = true } }
        }
    }

    private var overview: some View {
        NavigationStack {
            List {
                notices
                if imported != nil || vpn.canStop || vpn.stage == .blocked {
                    VPNPanel(vpn: vpn, profile: imported, prompt: $vpnPrompt)
                        .disabled(autoChecking)
                }
                if let profile = imported {
                    Section {
                        Button {
                            if profile.policy.primary == nil { tab = .nodes } else { routing = profile }
                        } label: { SelectedNodeCard(profile: profile) }
                            .buttonStyle(.plain).accessibilityIdentifier("profile.node")
                            .listRowInsets(EdgeInsets()).listRowBackground(Color.clear)
                    }
                    Section {
                        NavigationLink {
                            ConnectionDetails(vpn: vpn, profile: profile, delivered: delivered, probe: probe)
                        } label: {
                            LabeledContent {
                                Text(vpn.system.title)
                            } label: { Label("Connection status", systemImage: "waveform.path.ecg") }
                        }.accessibilityIdentifier("profile.connection")
                        profilePicker
                        routingButton(profile)
                        Button { managing = true } label: {
                            Label("Manage subscriptions", systemImage: "rectangle.stack")
                        }.accessibilityIdentifier("profile.subscriptions")
                        if profile.recovered { Label("Recovered the previous configuration", systemImage: "arrow.uturn.backward") }
                    }
                    if profile.subscriptionUpdated != nil {
                        SubscriptionStatus(profile: profile) {
                            subscription = SubscriptionRequest(token: profile.id, updating: true, profileName: profile.directory.name)
                        }
                    }
                } else if loaded && !blocked {
                    Section {
                        VStack(spacing: 12) {
                            RouteLogo().frame(width: 100, height: 100)
                            Text("Set up NodalRoute").font(.title2.bold())
                            Text("Add a trusted HTTPS subscription or import your own nodes. You can review the list before connecting.")
                                .foregroundStyle(.secondary)
                        }
                        .multilineTextAlignment(.center).frame(maxWidth: .infinity).padding(.vertical, 22)
                        .listRowBackground(Color.clear)
                    }
                    Section { addActions }
                    #if NR_STORE
                    Section {
                        NavigationLink { RoutePreview() } label: {
                            Label("Try Rule Lab", systemImage: "arrow.triangle.branch")
                        }.accessibilityIdentifier("store.demo")
                    }
                    #endif
                }
            }
            .navigationTitle("NodalRoute")
            .toolbar {
                if imported != nil {
                    ToolbarItem(placement: .primaryAction) {
                        Menu { addActions } label: { Label("Add profile", systemImage: "plus") }
                    }
                }
            }
        }
    }

    private var activity: some View {
        NavigationStack {
            List {
                if let profile = imported {
                    Section {
                        RecentTests(profile: profile)
                    } header: { Text("Recent latency tests") }
                    footer: { Text("Past measurements only. Successes expire after 15 minutes, failures after 2 minutes.") }
                    .privacySensitive().redacted(reason: scene == .active ? [] : .privacy)
                    Section {
                        NavigationLink { RuleLabView(policy: profile.policy, draft: false) } label: {
                            Label("Rule Lab", systemImage: "point.3.connected.trianglepath.dotted")
                        }.accessibilityIdentifier("activity.lab")
                        NavigationLink { QualityHistory(profile: profile) } label: {
                            Label("Node quality", systemImage: "chart.xyaxis.line")
                        }.accessibilityIdentifier("quality.history")
                        if profile.subscriptionUpdated != nil {
                            NavigationLink { UpdateHistory(state: profile.refresh) } label: {
                                Label("Update history", systemImage: "clock.arrow.circlepath")
                            }
                        }
                    }
                    if let checked = profile.refresh.checked {
                        Section("Subscription") {
                            LabeledContent("Last checked") { Text(checked, format: .dateTime.month().day().hour().minute()) }
                            if let updated = profile.subscriptionUpdated {
                                LabeledContent("Last updated") { Text(updated, format: .dateTime.month().day().hour().minute()) }
                            }
                        }
                    }
                }
                #if NR_STORE
                Section {
                    NavigationLink("Try Rule Lab") { RoutePreview() }
                }
                #else
                Section {
                    if vpn.canStop || vpn.busy {
                        Text("Disconnect before running diagnostics.").foregroundStyle(.secondary)
                    } else {
                        Button { diagnostics = true } label: {
                            Label("Diagnostics", systemImage: "waveform.path.ecg")
                        }
                    }
                } footer: { Text("Check the local engine or view development tools.") }
                #endif
            }
            .navigationTitle("Activity")
        }
    }

    private var settings: some View {
        NavigationStack {
            List {
                notices
                if let profile = imported {
                    Section("Profiles") {
                        profilePicker
                        routingButton(profile)
                        Button { managing = true } label: {
                            Label("Manage subscriptions", systemImage: "rectangle.stack")
                        }.accessibilityIdentifier("profile.subscriptions")
                        if profile.subscriptionUpdated != nil || backgroundRefresh {
                            Toggle("Background subscription updates", isOn: $backgroundRefresh)
                        }
                        if backgroundRefresh {
                            Text("iOS schedules checks for the selected subscription when automatic updates are enabled and the tunnel is idle.")
                                .font(.footnote).foregroundStyle(.secondary)
                            if schedulingFailed {
                                Text("Could not schedule updates. Check Background App Refresh in Settings.").foregroundStyle(.orange)
                            }
                        }
                        Button("Rename profile") { editToken = profile.id; name = profile.directory.name; editingName = true }
                        if profile.subscriptionUpdated == nil {
                            Button("Update from file") { chooseFile(replace: true) }
                        }
                        LabeledContent("Version", value: String(profile.revision))
                        if let previous = profile.previous {
                            Button("Restore version \(String(previous))") {
                                editToken = profile.id
                                confirmingRollback = true
                            }.accessibilityIdentifier("profile.rollback")
                        }
                        Button("Delete this profile", role: .destructive) { editToken = profile.id; confirmingClear = true }
                    }
                    if profile.subscriptionUpdated != nil {
                        Section {
                            Picker("Automatic updates", selection: Binding(get: { profile.refresh.interval },
                                set: { perform(.schedule($0)) })) {
                                ForEach(RefreshInterval.allCases, id: \.self) { interval in
                                    switch interval {
                                    case .off: Text("Off").tag(interval)
                                    case .hourly: Text("Every hour").tag(interval)
                                    default: Text("Every \(interval.rawValue) hours").tag(interval)
                                    }
                                }
                            }.disabled(profile.metadataDamaged).accessibilityIdentifier("profile.schedule")
                            if let due = profile.nextRefresh {
                                LabeledContent("Next check") { Text(due, format: .dateTime.month().day().hour().minute()) }
                            }
                        } header: { Text("Subscription") } footer: {
                            Text("Checks the current subscription while the app is open. Removals and partial imports require review. Restoring a version turns off automatic updates.")
                        }
                    }
                }
                if loaded && !blocked {
                    Section("Add profile") { addActions }
                    Section("Encrypted profiles") {
                        if imported != nil {
                            Button { backup = .export } label: {
                                Label("Export encrypted profile", systemImage: "square.and.arrow.up")
                            }.accessibilityIdentifier("backup.export")
                        }
                        Button { backup = .restore } label: {
                            Label("Import encrypted profile", systemImage: "square.and.arrow.down")
                        }.accessibilityIdentifier("backup.restore")
                    }
                }
                #if NR_STORE
                Section {
                    NavigationLink("One-time unlock") { UnlockView() }.accessibilityIdentifier("store.unlock")
                    NavigationLink("Privacy and data use") { PrivacyDetails() }
                    NavigationLink("Help and licenses") { SupportView() }
                        .accessibilityIdentifier("licenses.help")
                }
                #endif
                Section {
                    LabeledContent("NodalRoute", value: Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "—")
                    Label("Stored on this device", systemImage: "lock.shield")
                } header: { Text("About") } footer: {
                    Text("Profiles, favorites and test history are encrypted on this device. Testing latency contacts your nodes and www.apple.com.")
                }
            }
            .navigationTitle("Settings")
        }
    }

    #if !NR_STORE
    private var tests: some View {
        Section {
            if let imported {
                #if targetEnvironment(simulator)
                Button("Simulate encrypted delivery") { verify(imported.id) }
                if delivered { Label("Local delivery check passed", systemImage: "checkmark.shield") }
                #else
                Button("Verify in extension") { confirmingDelivery = true }
                if delivered {
                    Label("Extension verified this version", systemImage: "checkmark.shield")
                    Button("Test selected node") { confirmingTunnel = true }
                } else if canRetryEnabled && !probe.needsCleanup {
                    Button("Verify with a temporary enabled profile") { confirmingEnabledCheck = true }
                }
                #endif
            }
            if busy { ProgressView() }
            if let failure { Label(failure, systemImage: "exclamationmark.triangle") }
        } header: { Text("Development checks") }
        .disabled(busy || probe.running)
    }

    #endif
    private var automaticID: String? {
        guard scene == .active, vpn.permitsChanges, vpnPrompt == nil, !busy, !probe.running, !diagnostics, !managing, routing == nil, subscription == nil,
              backup == nil, local == nil, !choosingFile, !editingName, !confirmingClear, !confirmingRollback, tab != .nodes, let profile = imported,
              let due = profile.nextJob else { return nil }
        return profile.id.uuidString + String(due.timeIntervalSince1970) + (profile.nextRule?.id.uuidString ?? "")
    }

    private func checkAutomatically() async {
        guard automaticID != nil, let profile = imported, let due = profile.nextJob else { return }
        do {
            while due > Date.now { try await Task.sleep(for: .seconds(min(due.timeIntervalSinceNow, 300))) }
            try Task.checkCancellation()
            guard profile.id == imported?.id, automaticID != nil else { return }
            autoChecking = true
            defer { autoChecking = false }
            let next: ProfileSummary?
            if profile.nextRule?.date == due {
                next = try await ProfileStore.shared.refreshRuleIfDue(expected: profile.id)
            } else {
                next = try await ProfileStore.shared.refreshIfDue(expected: profile.id)
            }
            if let updated = next, imported?.id == profile.id {
                if updated.id != profile.id { delivered = false; canRetryEnabled = false }
                imported = updated
                autoProblem = false
            }
        } catch is CancellationError { }
          catch ProfileError.stale { }
          catch { autoProblem = true }
    }

    private func reloadSummary() {
        guard let id = imported?.id, !busy else { return }
        Task {
            do {
                let summary = try await ProfileStore.shared.currentSummary(expected: id)
                if imported?.id == id { imported = summary }
            } catch ProfileError.stale { }
              catch { failure = "Couldn’t access the saved configuration. Check device storage and retry." }
        }
    }

    private var tabs: some View {
        TabView(selection: $tab) {
            overview.tabItem { Label("Overview", systemImage: "house") }.tag(Page.overview)
            Group {
                if let profile = imported {
                    NodeSelectionSheet(profile: profile, choose: { perform(.select($0)) },
                                       star: { perform(.favorite($0, $1)) }, reload: reloadSummary,
                                       manage: { local = LocalRequest(token: profile.id, intent: $0) })
                        .id(profile.directory.active)
                } else {
                    ContentUnavailableView {
                        Label("No nodes yet", systemImage: "point.3.connected.trianglepath.dotted")
                    } actions: {
                        if loaded && !blocked {
                            Menu { addActions } label: { Label("Add profile", systemImage: "plus") }
                        } else { Button("Overview") { tab = .overview } }
                    }
                }
            }.tabItem { Label("Nodes", systemImage: "point.3.connected.trianglepath.dotted") }.tag(Page.nodes)
            activity.tabItem { Label("Activity", systemImage: "clock") }.tag(Page.activity)
            settings.tabItem { Label("Settings", systemImage: "gearshape") }.tag(Page.settings)
        }
        .tint(.routeAccent)
        .overlay {
            if scene != .active {
                Color(uiColor: .systemBackground).ignoresSafeArea()
                    .overlay { RouteLogo().frame(width: 84, height: 84) }
            }
        }
        .disabled(busy || probe.running || vpn.busy)
        .onChange(of: scene, initial: true) { _, _ in
            #if DEBUG && !targetEnvironment(simulator)
            vpn.loadTrial(.standard)
            #endif
            vpn.invalidate()
        }
        .task(id: scene == .active ? vpn.permitsChanges : nil) {
            guard scene == .active else { return }
            while !Task.isCancelled {
                await vpn.refresh()
                // Status notifications wake a new read immediately. Keep a
                // slower fallback when no live traffic needs to be displayed.
                do { try await Task.sleep(for: .seconds(vpn.permitsChanges ? 20 : 1)) }
                catch { return }
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)
            .merge(with: NotificationCenter.default.publisher(for: .NEVPNConfigurationChange))) { _ in
            guard scene == .active, !vpn.busy else { return }
            vpn.invalidate()
            Task { await vpn.refresh() }
        }
        .onChange(of: probe.running) { _, running in
            if !running { Task { await vpn.refresh() } }
        }
        .confirmationDialog("Connect with NodalRoute?", isPresented: Binding(
            get: { vpnPrompt != nil }, set: { if !$0 { vpnPrompt = nil } }),
            titleVisibility: .visible, presenting: vpnPrompt) { action in
            Button(action.reconnect ? "Reconnect now" : "Allow and connect") {
                guard imported?.id == action.token, imported?.snapshotID == action.snapshot,
                      !probe.running, !busy, scene == .active else { return }
                Task { await vpn.connect(token: action.token, snapshot: action.snapshot, reconnect: action.reconnect) }
            }
            Button("Cancel", role: .cancel) {}
        } message: { request in
            if request.reconnect {
                Text("Test the new route via www.apple.com before stopping this session. A failed check cancels the switch. Reconnection can interrupt traffic and expose traffic outside the tunnel. Review direct rules and DNS first.")
            } else if let policy = imported?.policy {
                if policy.dns == .dot || policy.dns == .doh {
                    Text("This may replace your VPN. Startup and automatic groups check www.apple.com. Encrypted DNS is subject to routing rules. Traffic may leave the tunnel during reconnection.")
                } else if !policy.required.isEmpty {
                    Text("This may replace your VPN. Active automatic groups test members via www.apple.com. DNS uses \(policy.dns.name) via the default route. Direct rules bypass nodes. Traffic can leave the tunnel during disconnect or reconnect.")
                } else if policy.active.direct {
                    Text("This may replace your VPN. Direct rules expose matching traffic outside the node. DNS uses \(policy.dns.name) via the node. Startup checks www.apple.com. Traffic can leave the tunnel during disconnect or reconnect.")
                } else {
                    Text("This may replace your VPN. Traffic uses the selected node unless blocked. DNS uses \(policy.dns.name) via the node. Startup checks www.apple.com. Traffic can leave the tunnel during disconnect or reconnect.")
                }
            }
        }
    }

    private var scheduledTabs: some View {
        tabs
        .onChange(of: backgroundRefresh) { _, _ in
            schedulingFailed = !ProfileRefresh.schedule(imported?.nextRefresh)
        }
        .onChange(of: imported?.nextRefresh) { _, next in
            if loaded && !blocked { schedulingFailed = !ProfileRefresh.schedule(next) }
        }
        .onChange(of: scene) { _, value in
            if value == .background && loaded && !blocked {
                schedulingFailed = !ProfileRefresh.schedule(imported?.nextRefresh)
            } else if value == .active && backgroundRefresh && !busy && local == nil && loaded {
                perform(.restore)
            }
        }
        .task(id: scene == .active ? imported?.id : nil) {
            guard scene == .active, let profile = imported, profile.policy.monitor == true else { return }
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(60)) } catch { return }
                guard scene == .active, imported?.id == profile.id else { return }
                if !busy && !probe.running && vpnPrompt == nil && !autoChecking && local == nil && routing == nil &&
                   subscription == nil && !managing && !editingName && !choosingFile && backup == nil && !confirmingClear && !confirmingRollback {
                    guard vpn.stage == .online, vpn.runningSnapshot == profile.snapshotID else { continue }
                    await vpn.monitor(profile)
                    if !Task.isCancelled { reloadSummary() }
                }
            }
        }
        .task(id: automaticID) { await checkAutomatically() }
    }

    var body: some View {
        scheduledTabs
        .sheet(item: $local) { request in
            LocalProfileView(request: request, reload: { perform(.restore) }) { profile in
                imported = profile
                damaged = nil
                blocked = false
                delivered = false
                canRetryEnabled = false
                autoProblem = false
                failure = nil
                if tab != .nodes { tab = .overview }
            }.tint(.routeAccent)
        }
        .sheet(item: $backup) { action in
            BackupView(operation: action, expected: imported?.id) { newProfile in
                imported = newProfile
                delivered = false
                canRetryEnabled = false
                failure = nil
                tab = .overview
            }.tint(.routeAccent)
        }
        .sheet(item: $routing, onDismiss: reloadSummary) { original in
            NavigationStack {
                RoutingView(profile: original) { policy in
                    guard !busy, original.id == imported?.id else {
                        return "The saved version needs to be reloaded. Retry before making changes."
                    }
                    busy = true
                    failure = nil
                    delivered = false
                    canRetryEnabled = false
                    await apply(.policy(policy), expected: original.id)
                    return failure
                }
            }.tint(.routeAccent)
        }
        .sheet(isPresented: $managing, onDismiss: reloadSummary) {
            if let profile = imported {
                SubscriptionManager(profile: profile, busy: busy, failure: failure, perform: perform)
                    .tint(.routeAccent)
            } else {
                ContentUnavailableView("Retry loading", systemImage: "exclamationmark.triangle")
            }
        }
        .sheet(item: $subscription, onDismiss: reloadSummary) { request in
            SubscriptionSheet(request: request) { draft, index, approved in
                perform(.applySubscription(draft, index, approveExtraction: approved))
            }
        }
    #if !NR_STORE
        .sheet(isPresented: $diagnostics) {
            DiagnosticsView(probe: probe) { tests }
            .confirmationDialog("Save a disabled temporary VPN profile? The extension checks the node without starting a tunnel.", isPresented: $confirmingDelivery, titleVisibility: .visible) {
                Button("Verify in extension") { if let imported { verify(imported.id) } }
            }
            #if !targetEnvironment(simulator)
            .confirmationDialog("Temporarily enabling this profile can replace the VPN selection. Continue only on an idle device. No tunnel will start.", isPresented: $confirmingEnabledCheck, titleVisibility: .visible) {
                Button("Enable for offline verification") { if let imported { verify(imported.id, enabled: true) } }
            }
            .confirmationDialog("This test can change your VPN selection. Use an idle device. Only 192.0.2.42 will enter the temporary tunnel. The node will make TLS connections to www.apple.com. The test then stops and removes its profile.", isPresented: $confirmingTunnel, titleVisibility: .visible) {
                Button("Start temporary tunnel") { if let imported { testNode(imported.id) } }
            }
            #endif
        }
    #endif
        .alert("Rename profile", isPresented: $editingName) {
            TextField("Profile name", text: $name)
            Button("Save") { performConfirmed(.rename(name)) }
            Button("Cancel", role: .cancel) {}
        }
        .task { if !loaded && !busy { perform(.restore) } }
        .confirmationDialog("Delete this profile, its versions and keys?", isPresented: $confirmingClear, titleVisibility: .visible) {
            Button("Delete this profile", role: .destructive) { performConfirmed(.clear) }
        } message: {
            Text(verbatim: (damaged ?? imported?.directory)?.name ?? "").privacySensitive()
        }
        .confirmationDialog("Restore the previous version?", isPresented: $confirmingRollback, titleVisibility: .visible) {
            Button("Restore version") { performConfirmed(.rollback) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This restores the saved nodes and routes and turns off automatic updates and monitoring. An active tunnel keeps its current settings.")
        }
        .fileImporter(isPresented: $choosingFile, allowedContentTypes: [.data]) { result in
            switch result {
            case .success(let url):
                local = LocalRequest(token: fileToken, intent: .source(.file(url), replacing: replacing))
            case .failure(let error) where (error as? CocoaError)?.code == .userCancelled: break
            case .failure: failure = NodeError.file.message
            }
        }
    }

    #if !NR_STORE
    #if !targetEnvironment(simulator)
    private func testNode(_ token: UUID) {
        guard !busy, !probe.running, delivered, imported?.id == token else { return }
        busy = true
        testing = true
        failure = nil
        Task {
            defer { busy = false; testing = false }
            do {
                try await probe.testSelected(expected: token)
            } catch {
                failure = probe.needsCleanup ? "Check the test profile in VPN settings" :
                    "Node test failed. Check the node and retry. The saved version is unchanged."
            }
        }
    }
    #endif

    private func verify(_ token: UUID, enabled: Bool = false) {
        guard !busy, !probe.running else { return }
        busy = true
        delivered = false
        canRetryEnabled = false
        failure = nil
        Task {
            defer { busy = false }
            do {
                try await probe.verifyDelivery(expected: token, enableForCheck: enabled)
                delivered = imported?.id == token
            } catch {
                canRetryEnabled = !enabled && probe.deliveryUnclaimed && !probe.needsCleanup
                if canRetryEnabled {
                    failure = "No extension receipt while disabled. Keep your current VPN or retry later on an idle device."
                } else {
                    failure = probe.needsCleanup ? "Check the test profile in VPN settings" :
                        "Delivery failed. Check permissions and retry."
                }
            }
        }
    }

    #endif
    private func performConfirmed(_ action: ProfileStore.Action) {
        guard let editToken, editToken == (damaged?.token ?? imported?.id) else {
            failure = "The saved version needs to be reloaded. Retry before making changes."
            return
        }
        perform(action)
    }

    private func perform(_ action: ProfileStore.Action) {
        guard !busy else { return }
        busy = true
        failure = nil
        delivered = false
        canRetryEnabled = false
        let expected = damaged?.token ?? imported?.id
        Task { await apply(action, expected: expected) }
    }

    private func apply(_ action: ProfileStore.Action, expected: UUID?) async {
        defer { busy = false; loaded = true }
        do {
            let store = ProfileStore.shared
            var result = try await store.perform(action, expected: expected)
            #if DEBUG && targetEnvironment(simulator)
            if case .restore = action, !loaded, result == nil,
               ProcessInfo.processInfo.arguments.contains("-NRProductExample") {
                let example = """
                ss://aes-128-gcm:test@alpha.test:443#Tokyo%2001
                trojan://example@beta.test:443?security=tls#Singapore%2002
                ss://aes-256-gcm:test@gamma.test:443#Frankfurt%2003
                """
                let draft = try await store.reviewSubscription(address: "https://demo.test/list", expected: nil) { _ in
                    let expiry = Int(Date().addingTimeInterval(21 * 86400).timeIntervalSince1970)
                    return SubscriptionDownload(data: Data(example.utf8),
                        usage: SubscriptionUsage("upload=7200000000; download=39400000000; total=120000000000; expire=\(expiry)"))
                }
                let created = try await store.perform(.applySubscription(draft.id, 0))!
                let named = try await store.perform(.rename("Orbit"), expected: created.id)!
                result = try await store.setFavorite(true, index: 1, expected: named.id)
            }
            if case .restore = action, !loaded, result == nil,
               ProcessInfo.processInfo.arguments.contains("-NRSubscriptionExample") {
                let a = "ss://aes-128-gcm:test@first.test:443#Alpha"
                let b = "trojan://example@second.test:443?security=tls#Beta"
                let c = "ss://aes-256-gcm:test@third.test:443#Gamma"
                let initial = try await store.previewSubscription(address: "https://sub.test/list", expected: nil) { _ in
                    Data([a, b].joined(separator: "\n").utf8)
                }
                result = try await store.perform(.applySubscription(initial.id, 1))
                let next = try await store.previewSubscription(address: nil, expected: result?.id) { _ in
                    let incompatible = "trojan://synthetic@unsafe.test:443?allowInsecure=1"
                    return Data([b, a, c, "vmess://example", "tuic://dummy", incompatible].joined(separator: "\n").utf8)
                }
                subscription = SubscriptionRequest(token: result?.id, updating: true, fixture: next)
            }
            if case .restore = action, !loaded, result == nil,
               ProcessInfo.processInfo.arguments.contains("-NRImportExample") {
                let sample = """
                ss://aes-128-gcm:test@first.test:443#Alpha
                trojan://example@second.test:443?security=tls#Beta
                vless://727ff9c2-60fc-41be-ab31-d8cb08595425@third.test:443?security=tls#Gamma
                """
                let first = try await store.perform(.save(.text(Data(sample.utf8)), 1))
                let second = try await store.perform(.save(.text(Data(sample.utf8)), 0), expected: first?.id)
                result = try await store.perform(.select(2), expected: second?.id)
            }
            if case .restore = action, !loaded, let result,
               ProcessInfo.processInfo.arguments.contains("-NRCheckDelivery") {
                try await probe.verifyDelivery(expected: result.id)
                delivered = true
            }
            if case .restore = action, !loaded, result != nil,
               ProcessInfo.processInfo.arguments.contains("-NRShowNodes") {
                tab = .nodes
            }
            #endif
            if case .save = action { tab = .overview }
            if case .applySubscription = action { tab = .overview }
            autoProblem = false
            imported = result
            damaged = nil
            blocked = false
        } catch VPNFailure.selection {
            failure = "A group member changed or disappeared. Edit the group before updating this profile."
        } catch let error as NodeError {
            if tab == .nodes { tab = .overview }
            if case .policy = action {
                failure = "The routing policy couldn't be verified. The saved version is unchanged. Check the rules or reduce their size."
            } else {
                failure = error.message
            }
        } catch {
            if tab == .nodes { tab = .overview }
            let issue = error as? ProfileError ?? .storage
            if case .restore = action { blocked = true }
            if case .clear = action { blocked = true }
            if issue == .stale || issue == .unconfirmed || issue == .keychain { blocked = true }
            if blocked {
                imported = nil
                damaged = nil
                if issue == .damaged || issue == .incompatible {
                    damaged = try? await ProfileStore.shared.profileDirectory()
                }
            }
            switch issue {
            case .full: failure = "Up to eight profiles. Update an existing profile or delete one first."
            case .invalidName: failure = "Choose a unique nonempty name up to 64 UTF-8 bytes."
            case .keychain:
                failure = "Keychain unavailable. Unlock this device and retry."
            case .storage:
                failure = "Couldn’t access the saved configuration. Check device storage and retry."
            case .damaged:
                failure = "This version failed verification. Retry or clear the saved versions and import again."
            case .incompatible:
                failure = "This version is incompatible. Check the app version before reimporting."
            case .stale, .unconfirmed:
                failure = "The saved version needs to be reloaded. Retry before making changes."
            }
        }
    }
}
