import SwiftUI
import UniformTypeIdentifiers

extension Color {
    static let routeAccent = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 1, green: 0.54, blue: 0.35, alpha: 1)
            : UIColor(red: 0.77, green: 0.23, blue: 0.09, alpha: 1)
    })
}

struct RouteLogo: View {
    var body: some View {
        if let path = Bundle.main.path(forResource: "icon", ofType: "png"),
           let icon = UIImage(contentsOfFile: path) {
            Image(uiImage: icon).resizable().scaledToFit().accessibilityHidden(true)
        }
    }
}

// A decorative route, independent of live connections or traffic.
private struct RouteArtwork: View {
    var body: some View {
        Canvas { context, size in
            let w = size.width, h = size.height
            for i in 0..<9 {
                let y = CGFloat(i) * 7
                var curve = Path()
                curve.move(to: CGPoint(x: 0, y: h * 0.96 + y))
                curve.addCurve(to: CGPoint(x: w, y: 0.23 * h + y),
                               control1: CGPoint(x: w * 0.48, y: h * 1.24 + y),
                               control2: CGPoint(x: w * 0.59, y: h * 0.12 + y))
                context.stroke(curve, with: .color(.white.opacity(0.08)), lineWidth: 1)
            }
            let anchor = CGPoint(x: w * 0.82, y: h * 0.46)
            var line = Path()
            line.move(to: CGPoint(x: w * 0.46, y: h + 5))
            line.addQuadCurve(to: anchor, control: CGPoint(x: w * 0.68, y: h * 0.77))
            line.addQuadCurve(to: CGPoint(x: w * 1.05, y: h * 0.10), control: CGPoint(x: w * 0.96, y: h * 0.12))
            let coral = Color(red: 1, green: 0.48, blue: 0.29)
            context.stroke(line, with: .color(coral), lineWidth: 2.5)
            for radius in [26.0, 15, 6] {
                context.fill(Path(ellipseIn: CGRect(x: anchor.x - radius, y: anchor.y - radius,
                                                     width: radius * 2, height: radius * 2)),
                             with: .color(coral.opacity(radius == 6 ? 1 : 0.23)))
            }
        }.accessibilityHidden(true)
    }
}

struct SelectedNodeCard: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    let profile: ProfileSummary
    @Environment(\.scenePhase) private var phase

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label(profile.policy.primary == nil ? "Selected node" : "Default group", systemImage: "point.3.connected.trianglepath.dotted")
                .font(.subheadline.weight(.medium)).foregroundStyle(.white.opacity(0.83))
            VStack(alignment: .leading, spacing: 5) {
                Text(verbatim: profile.policy.primary?.name ?? profile.names[profile.selected]).font(.title.bold()).lineLimit(typeSize.isAccessibilitySize ? nil : 2)
                Group {
                    if let group = profile.policy.primary { Text(group.strategy.title) }
                    else { Text(verbatim: profile.protocolLabel) }
                }.font(.subheadline).foregroundStyle(.white.opacity(0.84))
            }
            .padding(.trailing, typeSize.isAccessibilitySize ? 0 : 66)
            .privacySensitive()
            .redacted(reason: phase == .active ? [] : .privacy)
            HStack(spacing: 5) {
                if profile.policy.primary == nil { Text("Choose node (\(profile.names.count))") }
                else { Text("Policy groups") }
                Image(systemName: "chevron.right").font(.caption.bold())
            }
            .font(.subheadline.weight(.semibold))
            .padding(.vertical, 8).padding(.horizontal, 14)
            .background(.white.opacity(0.14), in: Capsule())
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .foregroundStyle(.white)
        .padding(22)
        .background {
            ZStack {
                LinearGradient(colors: [Color(red: 0.09, green: 0.13, blue: 0.22),
                                        Color(red: 0.16, green: 0.23, blue: 0.36)],
                               startPoint: .topLeading, endPoint: .bottomTrailing)
                if !typeSize.isAccessibilitySize { RouteArtwork().accessibilityHidden(true) }
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
    }
}

struct UsageView: View {
    let usage: SubscriptionUsage
    @Environment(\.scenePhase) private var phase
    private func bytes(_ number: Int64) -> String {
        number.formatted(.byteCount(style: .file, allowedUnits: [.bytes, .kb, .mb, .gb, .tb]))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let used = usage.used {
                HStack(alignment: .firstTextBaseline) {
                    Text(bytes(used)).font(.title2.bold())
                    if let total = usage.total {
                        Text("/ " + bytes(total)).font(.subheadline).foregroundStyle(.secondary)
                    }
                }
                if let total = usage.total {
                    ProgressView(value: min(Double(used) / Double(total), 1))
                        .tint(used >= total ? .red : Color.routeAccent)
                        .accessibilityLabel("Subscription usage")
                    if used >= total {
                        Label("Quota reached", systemImage: "exclamationmark.circle").foregroundStyle(.red)
                    } else {
                        LabeledContent("Remaining", value: bytes(total - used))
                    }
                }
            } else if let total = usage.total {
                LabeledContent("Data allowance", value: bytes(total))
            }
            if usage.upload != nil || usage.download != nil {
                HStack(spacing: 16) {
                    if let upload = usage.upload { Label(bytes(upload), systemImage: "arrow.up") }
                    if let download = usage.download { Label(bytes(download), systemImage: "arrow.down") }
                }.font(.subheadline).foregroundStyle(.secondary)
            }
            if let expires = usage.expires {
                TimelineView(.periodic(from: .now, by: 60)) { clock in
                    LabeledContent {
                        Text(expires, format: .dateTime.year().month().day().hour().minute())
                    } label: {
                        if expires <= clock.date { Text("Expired").foregroundStyle(.red) }
                        else { Text("Expires") }
                    }
                }
            }
        }
        .padding(.vertical, 5)
        .privacySensitive().redacted(reason: phase == .active ? [] : .privacy)
    }
}

struct SubscriptionStatus: View {
    let profile: ProfileSummary
    let review: () -> Void

    var body: some View {
        Section {
            if let usage = profile.refresh.usage { UsageView(usage: usage) }
            else { Text("The provider did not report usage or expiry.").foregroundStyle(.secondary) }
            if let checked = profile.refresh.checked ?? profile.subscriptionUpdated {
                LabeledContent("Last checked") { Text(checked, format: .dateTime.month().day().hour().minute()) }
            }
            if profile.refresh.outcome == .failed {
                Label("Refresh failed. The saved version is unchanged.", systemImage: "exclamationmark.triangle")
            } else if profile.refresh.outcome == .review {
                Label("Review changes before updating this profile.", systemImage: "exclamationmark.circle")
            }
            Button(action: review) {
                Label(profile.refresh.outcome == .review ? "Review update" : "Update subscription",
                      systemImage: "arrow.triangle.2.circlepath")
            }
        } header: {
            Text("Subscription usage")
        } footer: {
            Text("Reported by your provider. This is not a device traffic counter.")
        }
    }
}

struct RecentTests: View {
    let profile: ProfileSummary
    var body: some View {
        TimelineView(.periodic(from: .now, by: 30)) { clock in
            let rows = profile.latency.filter { $0.value.valid(at: clock.date) }
                .sorted { $0.value.date > $1.value.date }
            if rows.isEmpty {
                Text("No recent measurements").foregroundStyle(.secondary)
            } else {
                ForEach(rows, id: \.key) { index, sample in
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(verbatim: profile.names[index])
                            Text(sample.date, style: .time).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if sample.milliseconds > 0 { Text("\(sample.milliseconds) ms").monospacedDigit() }
                        else { Text("Failed").foregroundStyle(.secondary) }
                    }
                }
            }
        }
    }
}

extension ConnectionState.Phase {
    var title: LocalizedStringKey {
        switch self {
        case .unknown: "Status unknown"
        case .unavailable: "Simulator only"
        case .absent: "Not configured"
        case .disabled: "Disabled"
        case .invalid: "Invalid configuration"
        case .disconnected: "Disconnected"
        case .connecting: "Connecting"
        case .connected: "Tunnel connected"
        case .reconnecting: "Reconnecting"
        case .disconnecting: "Disconnecting"
        }
    }
}

private struct DiagnosticFile: FileDocument {
    static var readableContentTypes: [UTType] { [.json] }
    let data: Data
    init(_ data: Data) { self.data = data }
    init(configuration: ReadConfiguration) throws { throw CocoaError(.fileReadUnsupportedScheme) }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

struct ConnectionDetails: View {
    @State private var document: DiagnosticFile?
    @State private var exporting = false
    @State private var exportFailed = false
    @Environment(\.scenePhase) private var phase
    @ObservedObject var vpn: VPNController
    let profile: ProfileSummary
    let delivered: Bool
    @ObservedObject var probe: DeviceProbe

    private func policyRows(_ plan: ActivePolicy) -> some View {
        Group {
            LabeledContent("Routing mode") { Text(plan.mode.title) }
            LabeledContent("DNS", value: plan.dns.name)
            LabeledContent("Active rules", value: String(plan.count))
            if plan.direct {
                Label("Direct IP rules enabled", systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
            }
        }
    }

    @ViewBuilder private var routes: some View {
        if vpn.runningSnapshot == profile.snapshotID, let choices = vpn.metrics?.choices,
           choices.count == profile.policy.required.count, !choices.isEmpty {
            Section("Active group members") {
                ForEach(Array(profile.policy.required.enumerated()), id: \.element.id) { offset, group in
                    if group.members.contains(choices[offset]), profile.names.indices.contains(choices[offset]) {
                        LabeledContent {
                            Text(verbatim: profile.names[choices[offset]])
                        } label: { Text(verbatim: group.name) }
                    }
                }
            }.privacySensitive().redacted(reason: phase == .active ? [] : .privacy)
        }
    }

    private var dnsPath: some View {
        Section {
            if let plan = vpn.metrics?.policy {
                LabeledContent("Runtime DNS", value: plan.dns.name)
                if !plan.dns.configured {
                    Text(verbatim: plan.dns.servers.joined(separator: " · ")).monospacedDigit()
                } else if vpn.runningSnapshot == profile.snapshotID, let resolver = profile.policy.resolver {
                    Text(verbatim: resolver.addresses).privacySensitive().redacted(reason: phase == .active ? [] : .privacy)
                }
            } else {
                LabeledContent("Saved DNS", value: profile.policy.dns.name)
                Text("Waiting for a live extension report.").foregroundStyle(.secondary)
            }
            if let dns = vpn.metrics?.dnsPackets {
                LabeledContent("Port 53 sent", value: String(dns.sent))
                LabeledContent("Port 53 received", value: String(dns.received))
                if dns.sent > 0 && dns.received == 0 {
                    Label("No return packets seen yet. Check DNS and UDP support on the default route.", systemImage: "exclamationmark.triangle")
                }
            }
        } header: { Text("DNS path") } footer: {
            Text("Port 53 uses the default route before user rules. Counts cover visible TCP and UDP packets, not successful lookups. Encrypted DNS can use other paths. Node names may use system DNS at startup.")
        }
    }

    @ViewBuilder private var stability: some View {
        if let report = vpn.diagnostics(for: profile.snapshotID) {
            Section {
                if let h = report.provider {
                    LabeledContent("Engine and preflight", value: "\(h.engineMS) ms")
                    LabeledContent("Tunnel settings", value: "\(h.settingsMS) ms")
                    LabeledContent("Provider samples / gaps", value: "\(h.memorySamples) / \(h.samplingGaps)")
                    if h.memorySamples > 0 {
                        LabeledContent("Provider high water", value: String(format: "%.1f MiB", h.maxFootprintMiB))
                    }
                    LabeledContent("Sleep / wake", value: "\(h.sleeps) / \(h.wakes)")
                    LabeledContent("Wi-Fi → Cellular", value: String(h.wifiToCell))
                    LabeledContent("Cellular → Wi-Fi", value: String(h.cellToWiFi))
                    LabeledContent("Two-way IPv6 traffic") {
                        Text(h.ipv6Sent && h.ipv6Received ? "Observed" : "Not verified")
                    }
                    Text("Transitions require a stable path and fresh two-way traffic. They cannot confirm the exit.").font(.footnote)
                }
                LabeledContent("Verified reports", value: String(report.acceptedReports))
                if report.unansweredQueries > 0 {
                    LabeledContent("Unanswered queries", value: String(report.unansweredQueries))
                }
                if report.rejectedReports > 0 {
                    LabeledContent("Rejected reports", value: String(report.rejectedReports))
                }
                if report.resumedReporting > 0 {
                    LabeledContent("Reporting resumed", value: String(report.resumedReporting))
                }
                if report.observationGaps > 0 {
                    LabeledContent("Observation gaps over 5 seconds", value: String(report.observationGaps))
                }
                if let memory = report.memory {
                    LabeledContent("Memory samples", value: String(memory.samples))
                    LabeledContent("Highest observed footprint", value: String(format: "%.1f MiB", memory.maxFootprintMiB))
                    if !report.live {
                        LabeledContent("Last observed footprint", value: String(format: "%.1f MiB", memory.lastFootprintMiB))
                        LabeledContent("Peak resident memory", value: String(format: "%.1f MiB", memory.peakResidentMiB))
                    }
                    if let change = memory.medianChangeMiB {
                        LabeledContent("Footprint change", value: String(format: "%+.1f MiB", change))
                            .accessibilityIdentifier("diagnostics.change")
                    }
                }
            } header: {
                Text(report.live ? "Session stability" : "Last verified session · historical")
            } footer: {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Provider sampling runs independently of the app. Foreground reports can have gaps while the app is in the background.")
                    if report.memory?.medianChangeMiB != nil {
                        Text("After the first minute, the first and latest seven samples at least five seconds apart are compared by median. A rise alone does not establish a leak.")
                    }
                }
            }
        }
    }

    private var exportSection: some View {
        Section {
            Button {
                do {
                    document = DiagnosticFile(try vpn.diagnosticJSON(policy: profile.policy, snapshot: profile.snapshotID))
                    exporting = true
                } catch { exportFailed = true }
            } label: {
                Label("Export redacted report", systemImage: "square.and.arrow.up")
            }.accessibilityIdentifier("diagnostics.export")
            if exportFailed { Text("Export failed. Check storage and try again.") }
        } footer: {
            Text("Includes status, error categories, routing, traffic indicators, memory, lifecycle and test summaries. No addresses, names, credentials, timestamps or access history.")
        }
    }

    var body: some View {
        List {
            Section {
                LabeledContent("Local configuration") { Text("Loaded") }
                policyRows(profile.policy.active)
                LabeledContent("Extension receipt") {
                    #if targetEnvironment(simulator)
                    Text(delivered ? "Simulated" : "Not verified")
                    #else
                    Text(delivered || (vpn.stage == .online && vpn.runningSnapshot == profile.snapshotID) ? "Verified" : "Not verified")
                    #endif
                }
            } footer: {
                Text("Loading a profile or checking delivery does not start a VPN.")
            }
            Section {
                LabeledContent("System tunnel") { Text(vpn.system.title) }
                if let issue = vpn.problem { Label(issue.message, systemImage: "exclamationmark.triangle") }
                if let metrics = vpn.metrics {
                    if let plan = metrics.policy {
                        policyRows(plan)
                        if vpn.runningSnapshot != profile.snapshotID || plan != profile.policy.active {
                            Label("Reconnect to apply the saved policy and node.", systemImage: "arrow.clockwise")
                        }
                    } else { Text("The extension did not report a policy.") }
                    if let memory = metrics.memory {
                        LabeledContent("Extension footprint", value: String(format: "%.1f MiB", Double(memory.footprint) / 1048576))
                        LabeledContent("Peak resident memory", value: String(format: "%.1f MiB", Double(memory.peakResident) / 1048576))
                    }
                    LabeledContent("Node TLS preflight") { Text("Passed at startup") }
                    LabeledContent("Last report") { Text(metrics.sampledAt, format: .dateTime.hour().minute().second()) }
                }
                LabeledContent("Packet flow") {
                    if let sample = vpn.metrics, sample.up > 0 && sample.down > 0 {
                        Text("Bidirectional")
                    } else { Text("Not verified") }
                }
                #if !NR_STORE
                if probe.connection.validatesTraffic(for: profile.id) {
                    LabeledContent("Test traffic") { Text("Verified") }
                }
                #endif
                if vpn.exitResult == nil || vpn.runningSnapshot != profile.snapshotID {
                    LabeledContent("Public exit address") { Text("Not verified") }
                }
            } header: { Text("Live diagnostics") } footer: {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Counters cover IP packets accepted by the tunnel and written back to iOS. They do not verify the public exit address or include transport overhead.")
                    if vpn.system == .unknown || vpn.system == .invalid {
                        Text("Check the NodalRoute configuration in VPN settings, then reopen the app.")
                    }
                }
            }
            routes
            LiveInsights(vpn: vpn, profile: profile).id(profile.snapshotID)
            dnsPath
            stability
            #if DEBUG && !targetEnvironment(simulator)
            TrialSection(vpn: vpn, snapshot: profile.snapshotID)
            #endif
            exportSection
        }
        .fileExporter(isPresented: $exporting, document: document, contentType: .json, defaultFilename: "NodalRoute-Diagnostics") { result in
            if case .failure = result { exportFailed = true } else { exportFailed = false }
            document = nil
        }
        .refreshable { await vpn.refresh() }
        .navigationTitle("Connection status").navigationBarTitleDisplayMode(.inline)
    }
}

#if DEBUG && !targetEnvironment(simulator)
private struct TrialSection: View {
    @ObservedObject var vpn: VPNController
    let snapshot: UUID
    @State private var domain = ""
    @State private var confirming = false
    @State private var checking = false
    @State private var feedback: LocalizedStringKey?
    @State private var task: Task<Void, Never>?

    var body: some View {
        Section {
            if let trial = vpn.trial {
                if trial.matches(snapshot) {
                    let stats = trial.summary
                    LabeledContent("Verified starts / attempts", value: "\(stats.verified) / \(stats.attempts)")
                    LabeledContent("Confirmed stops", value: String(stats.stopped))
                    if let p95 = stats.p95MS { LabeledContent("Startup P95", value: "\(p95) ms") }
                    LabeledContent("Consecutive active days", value: String(stats.activeDays))
                    LabeledContent("Longest session", value: Duration.seconds(stats.longestSeconds).formatted())
                    LabeledContent("Exit challenges passed", value: String(stats.exitChecks))
                    if vpn.stage == .online && vpn.runningSnapshot == snapshot {
                        TextField("Controlled test domain", text: $domain)
                            .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                        Text("Uses a random subdomain over HTTPS. The test server will see your exit address.")
                            .font(.footnote).foregroundStyle(.secondary)
                        if checking {
                            ProgressView("Checking test endpoint…")
                        } else if !domain.isEmpty {
                            Button("Run exit challenge") {
                                feedback = nil
                                checking = true
                                task = Task {
                                    defer { checking = false }
                                    do {
                                        _ = try await vpn.checkExit(domain: domain, snapshot: snapshot)
                                        feedback = "The controlled endpoint confirmed this request."
                                    } catch {
                                        guard !Task.isCancelled else { return }
                                        feedback = "No proof. Check the test domain, approved exit and current session."
                                    }
                                }
                            }.buttonStyle(.borderless)
                        }
                        if let feedback { Text(feedback).font(.footnote) }
                    }
                } else {
                    Text("Recording is paused for a different profile revision.")
                }
                Button("End and erase trial", role: .destructive) { confirming = true }
                    .buttonStyle(.borderless)
                    .confirmationDialog("Erase local trial results?", isPresented: $confirming) {
                        Button("Erase", role: .destructive) {
                            task?.cancel()
                            vpn.setTrial(snapshot: nil)
                        }
                    }
            } else if vpn.canConnect {
                Button("Record stability trial") { vpn.setTrial(snapshot: snapshot) }.buttonStyle(.borderless)
            } else {
                Text("Start recording while disconnected.")
            }
        } header: { Text("Device validation") } footer: {
            Text("Records the first 30 attempts and days with two-way activity in UTC for this revision. Local only. Does not start or switch VPNs.")
        }
        .onChange(of: domain) { _, _ in feedback = nil; task?.cancel() }
        .onChange(of: vpn.stage) { _, stage in
            if stage != .online { feedback = nil; task?.cancel() }
        }
        .onDisappear { task?.cancel() }
    }
}
#endif

private struct LiveInsights: View {
    @ObservedObject var vpn: VPNController
    let profile: ProfileSummary
    @Environment(\.scenePhase) private var phase
    @State private var target = ""
    @State private var expected = ""
    @State private var failed = false
    @State private var task: Task<Void, Never>?

    var body: some View {
        if vpn.stage == .online && vpn.runningSnapshot == profile.snapshotID {
            Section {
                TextField("HTTPS service returning a plain IP", text: $target)
                    .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                TextField("Expected IP (optional)", text: $expected)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                if let task {
                    HStack {
                        ProgressView()
                        Spacer()
                        Button("Cancel") { task.cancel(); vpn.clearExitObservation() }
                    }
                } else { Button("Check exit") { check() } }
                if failed { Text("No fresh result. Check the HTTPS address, response format and connection.").foregroundStyle(.orange) }
                if let result = vpn.exitResult {
                    LabeledContent("Public exit address", value: result.address)
                    Text(verbatim: result.host)
                    Text(result.measured, style: .time)
                    if let matches = result.matches {
                        if matches { Label("Matches expected IP", systemImage: "checkmark.circle") }
                        else { Label("Unexpected exit IP", systemImage: "exclamationmark.triangle").foregroundStyle(.orange) }
                    }
                }
            } header: { Text("Exit observation") } footer: {
                Text("This service sees your IP. The result covers this request only and expires after two minutes. Use a trusted HTTPS address without a query.")
            }
            .privacySensitive().redacted(reason: phase == .active ? [] : .privacy)
            .onChange(of: target) { resetObservation() }
            .onChange(of: expected) { resetObservation() }
            .onChange(of: phase) { if phase != .active { resetObservation() } }
            .onDisappear { resetObservation() }
            if let hits = vpn.ruleHits, hits.count == 67 {
                let rules = profile.policy.effective
                Section {
                    LabeledContent("DNS flows", value: String(hits[65]))
                    LabeledContent("Default route flows", value: String(hits[64]))
                    LabeledContent("Unidentified host", value: String(hits[66]))
                    if profile.policy.mode == .rule {
                        ForEach(rules.indices, id: \.self) { i in
                            if i < 64 && hits[i] > 0 {
                                LabeledContent {
                                    Text(verbatim: String(hits[i]))
                                } label: {
                                    Text("Rule \(i + 1)")
                                    Text(verbatim: rules[i].action.rawValue)
                                }
                            }
                        }
                    }
                } header: { Text("Live rule matches") } footer: {
                    Text("Counts routing decisions for new flows, including blocks. No destinations are recorded.")
                }
            }
            if profile.policy.monitor == true {
                Section("Group monitoring") {
                    switch vpn.monitorState {
                    case .waiting: Text("Waiting for scheduled check")
                    case .healthy: Text("Active members reachable")
                    case .confirming: Text("Waiting for a second failed check")
                    case .unavailable: Text("Check failed. Review group members and connection status.")
                    case .switching: Text("Reconnecting")
                    case .switched: Text("Switched to a reachable member")
                    }
                }
            }
        }
        if !vpn.events.isEmpty {
            Section("Recent VPN events") {
                ForEach(Array(vpn.events.indices.reversed()), id: \.self) { index in
                    Text(vpn.events[index].title)
                }
                if let issue = vpn.problem ?? vpn.switchFailure { Text(issue.message).foregroundStyle(.orange) }
            }
        }
    }

    private func resetObservation() {
        task?.cancel()
        vpn.clearExitObservation()
        failed = false
    }

    private func check() {
        guard task == nil, phase == .active else { return }
        resetObservation()
        let expected = self.expected.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = try? SubscriptionSource.validatedURL(target) else { failed = true; return }
        task = Task {
            defer { task = nil }
            do { try await vpn.observeExit(url: url, expected: expected, snapshot: profile.snapshotID) }
            catch { if !Task.isCancelled { failed = true } }
        }
    }
}
