import SwiftUI

struct SubscriptionRequest: Identifiable {
    let id = UUID()
    let token: UUID?
    let updating: Bool
    var address = ""
    var target: UUID?
    var profileName: String?
    var editing = false
    var needsURL: Bool { !updating || editing }
    #if DEBUG && targetEnvironment(simulator)
    var fixture: SubscriptionPreview?
    #endif
}

struct SubscriptionSheet: View {
    let request: SubscriptionRequest
    let apply: (UUID, Int, Bool) -> Void
    @State private var approved = false
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scene
    @State private var address = ""
    @State private var loading = false
    @State private var draft: SubscriptionPreview?
    @State private var selected: Int?
    @State private var problem: LocalizedStringKey?
    @State private var downloadID: UUID?

    var body: some View {
        NavigationStack {
            List {
                if let draft {
                    Section {
                        if let name = request.profileName {
                            LabeledContent("Profile", value: name).privacySensitive()
                                .redacted(reason: scene == .active ? [] : .privacy)
                        }
                        LabeledContent("Nodes", value: String(draft.names.count))
                        if draft.updating {
                            LabeledContent("Added", value: String(draft.added))
                            LabeledContent("Removed", value: String(draft.removed))
                        }
                    } footer: {
                        if selected == nil {
                            Text("The previous node has no unique match. Select a node to continue.")
                        } else if draft.updating && selected == draft.selection {
                            Text("The previous node is still selected.")
                        }
                    }
                    if let usage = draft.usage { Section("Subscription usage") { UsageView(usage: usage) } }
                    if draft.needsConsent {
                        Section {
                            if draft.skipped > 0 {
                                LabeledContent("Skipped entries", value: String(draft.skipped))
                                if draft.other > 0 {
                                    LabeledContent("Other protocols or groups", value: String(draft.other))
                                }
                                if draft.options > 0 {
                                    LabeledContent("Unsupported settings", value: String(draft.options))
                                }
                                if draft.malformed > 0 {
                                    LabeledContent("Invalid node data", value: String(draft.malformed))
                                }
                            }
                            if draft.singbox {
                                Text("Only standalone sing-box nodes will be imported. Routing, DNS, groups and other settings will be omitted.")
                            }
                            if draft.clash {
                                Text("Only standalone Clash nodes will be imported. Rules, groups, DNS and providers do not apply.")
                            }
                            Toggle("Import only the listed nodes", isOn: $approved)
                                .accessibilityIdentifier("subscription.approve")
                        } footer: {
                            if draft.updating && draft.removed > 0 {
                                Text("Saving replaces the old list. Cancel to keep all existing nodes.")
                            }
                        }
                    }
                    Section("Select a node") {
                        ForEach(draft.names.indices, id: \.self) { index in
                            Button { selected = index } label: {
                                HStack {
                                    NodeTitle(name: draft.names[index], detail: draft.protocols[index])
                                    Spacer()
                                    if selected == index { Image(systemName: "checkmark").foregroundStyle(.tint) }
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityAddTraits(selected == index ? .isSelected : [])
                        }
                    }
                    .privacySensitive()
                    .redacted(reason: scene == .active ? [] : .privacy)
                } else {
                    Section {
                        if let name = request.profileName {
                            LabeledContent("Profile", value: name).privacySensitive()
                                .redacted(reason: scene == .active ? [] : .privacy)
                        }
                        if request.needsURL {
                            SecureField("HTTPS subscription URL", text: $address)
                                .keyboardType(.URL).textInputAutocapitalization(.never)
                                .autocorrectionDisabled().privacySensitive().disabled(loading)
                        }
                        if request.needsURL, let host = (try? SubscriptionSource.validatedURL(address))?.host {
                            LabeledContent("Subscription host", value: host)
                                .privacySensitive().redacted(reason: scene == .active ? [] : .privacy)
                        }
                        if loading {
                            ProgressView("Downloading subscription…")
                        } else {
                            Button(LocalizedStringKey(request.needsURL ? "Preview subscription" : "Retry download")) {
                                loading = true
                                downloadID = UUID()
                            }
                            .disabled(request.needsURL && address.isEmpty)
                        }
                    } footer: {
                        VStack(alignment: .leading, spacing: 4) {
                            if request.editing {
                                Text("The saved link stays private. Changing it turns off automatic updates until you enable them again.")
                            }
                            Text("Use a trusted HTTPS link. The URL is encrypted with the saved profile. Redirects are blocked.")
                        }
                    }
                    if let problem {
                        Label(problem, systemImage: "exclamationmark.triangle")
                    }
                }
            }
            .navigationTitle(LocalizedStringKey(request.editing ? "Replace subscription URL" : request.updating ? "Update subscription" : "Add subscription"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                if let draft {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Save") {
                            guard let selected else { return }
                            self.draft = nil
                            apply(draft.id, selected, approved)
                            dismiss()
                        }
                        .disabled(selected == nil || (draft.needsConsent && !approved))
                    }
                }
            }
            .onAppear {
                #if DEBUG && targetEnvironment(simulator)
                if let fixture = request.fixture {
                    draft = fixture
                    selected = fixture.selection
                    return
                }
                #endif
                address = request.address
                if !request.needsURL && downloadID == nil { loading = true; downloadID = UUID() }
            }
            .task(id: downloadID) { [downloadID] in
                guard downloadID != nil else { return }
                await preview()
            }
            .onDisappear {
                address = ""
                if let id = draft?.id { Task { await ProfileStore.shared.discardPreview(id) } }
            }
        }
    }

    private func preview() async {
        problem = nil
        defer { loading = false }
        do {
            let result = try await ProfileStore.shared.reviewSubscription(
                address: request.needsURL ? address : nil, expected: request.token, target: request.target)
            guard !Task.isCancelled else {
                await ProfileStore.shared.discardPreview(result.id)
                return
            }
            approved = false
            draft = result
            selected = result.selection
            address = ""
        } catch is CancellationError { return }
          catch SubscriptionError.protocols {
              problem = "No supported nodes found. Request a subscription with Shadowsocks, Trojan, VLESS, VMess or Hysteria2 nodes."
          } catch SubscriptionError.options {
              problem = "No usable nodes. Check the cipher, TLS verification, transport and credentials. Ask for a compatible node list."
          } catch SubscriptionError.empty {
              problem = "No standalone nodes found. Use a node list, Clash proxies or sing-box outbounds. External providers are not fetched."
          } catch NodeError.invalid {
              problem = "The subscription response could not be read. Check that the link returns a node list instead of a sign-in or error page."
          } catch NodeError.unsupported {
              problem = "This subscription contains incompatible entries. Request a node-only link without nested URLs or routing settings."
          } catch let error as NodeError { problem = error.message }
          catch SubscriptionError.address { problem = "Enter a valid HTTPS link without a username, password or fragment." }
          catch SubscriptionError.redirect { problem = "Redirect blocked. Use the final HTTPS link." }
          catch SubscriptionError.unchanged { problem = "Already up to date. Your saved versions are unchanged." }
          catch ProfileError.full { problem = "Up to eight profiles. Update an existing profile or delete one first." }
          catch ProfileError.stale { problem = "The saved version needs to be reloaded. Retry before making changes." }
          catch ProfileError.keychain { problem = "Keychain unavailable. Unlock this device and retry." }
          catch { problem = "Download failed. Check the subscription URL and network, then retry." }
    }
}

private struct NodeTitle: View {
    let name: String
    let detail: String

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(verbatim: name).foregroundStyle(Color.primary).lineLimit(2)
            Text(verbatim: detail).font(.caption).foregroundStyle(Color.secondary)
        }
        .accessibilityElement(children: .combine)
    }
}

struct NodeSelectionSheet: View {
    let profile: ProfileSummary
    let choose: (Int) -> Void
    let star: (Int, Bool) -> Void
    let reload: () -> Void
    let manage: (LocalIntent) -> Void
    @Environment(\.scenePhase) private var scene
    @State private var search = ""
    @State private var order = NodeOrder.original
    @State private var grouped = false
    @State private var family: String?
    @State private var onlyFavorites = false
    @State private var samples: [Int: LatencySample] = [:]
    @State private var now = Date()
    private var results: [Int: Int] {
        samples.filter { $0.value.valid(at: now) }.mapValues(\.milliseconds)
    }
    @State private var pending: [Int] = []
    @State private var confirmedToken: UUID?
    @State private var active: Set<Int> = []
    @State private var finished = 0
    @State private var confirming = false
    @State private var job: Task<Void, Never>?
    @State private var stopped = false
    @State private var issue: LocalizedStringKey?

    var body: some View {
        let current = results
        let rows = profile.matchingNodes(search: search, order: order, results: current, family: family)
            .filter { !onlyFavorites || profile.favorites.contains($0) }
        let failed = rows.filter { current[$0] == 0 }
        let families = Set(profile.protocols.indices.map(profile.protocolFamily)).sorted()
        NavigationStack {
            List {
                Section {
                    if let family {
                        Button { self.family = nil } label: {
                            Label(family, systemImage: "xmark.circle.fill")
                        }.disabled(job != nil).accessibilityHint("Clear protocol filter")
                    }
                    if job == nil && !rows.isEmpty {
                        Button { confirm(rows) } label: {
                            Label("Test latency (\(rows.count))", systemImage: "speedometer")
                        }
                        if !failed.isEmpty {
                            Button { confirm(failed) } label: {
                                Label("Retry failed (\(failed.count))", systemImage: "arrow.clockwise")
                            }
                        }
                    }
                    if stopped {
                        Label("Stopped. Completed results are kept.", systemImage: "stop.circle")
                            .foregroundStyle(.secondary)
                    }
                    if let issue { Label(issue, systemImage: "exclamationmark.triangle") }
                } footer: {
                    if job == nil && !rows.isEmpty {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Only matching nodes are tested. Your selection stays unchanged.")
                            if grouped { Text("Regions are inferred from names and flags.") }
                        }
                    }
                }
                if grouped {
                    ForEach(profile.regions(rows), id: \.code) { group in
                        Section {
                            ForEach(group.indices, id: \.self) { index in nodeRow(index) }
                        } header: {
                            if group.code.isEmpty { Text("Unknown region") }
                            else { Text(verbatim: Locale.current.localizedString(forRegionCode: group.code) ?? group.code) }
                        }
                    }
                }
                Section {
                    if !grouped { ForEach(rows, id: \.self) { index in nodeRow(index) } }
                    if rows.isEmpty {
                        if onlyFavorites && profile.favorites.isEmpty {
                            Text("Star a node to see it here.")
                        } else { Text("No matching nodes") }
                        if job == nil && (onlyFavorites || family != nil || !search.isEmpty) {
                            Button("Clear filters") {
                                onlyFavorites = false
                                family = nil
                                search = ""
                            }.accessibilityIdentifier("nodes.reset")
                        }
                    }
                } footer: {
                    if !failed.isEmpty && job == nil {
                        Text("A test failed. Check credentials and connectivity, then retry.")
                    }
                }
            }
            .privacySensitive()
            .redacted(reason: scene == .active ? [] : .privacy)
            .safeAreaInset(edge: .top, spacing: 0) {
                // Search can hide the navigation bar. Keep cancellation visible
                // throughout filtered runs and when the list scrolls.
                if let job {
                    HStack(spacing: 16) {
                        ProgressView(value: Double(finished), total: Double(pending.count)) {
                            Text("Testing \(finished) of \(pending.count)")
                        }
                        Button("Stop", role: .destructive) { job.cancel() }
                            .buttonStyle(.bordered)
                    }
                    .padding(.horizontal, 24)
                    .padding(.vertical, 10)
                    .background(.bar)
                }
            }
            .navigationTitle("Nodes").navigationBarTitleDisplayMode(.inline)
            .searchable(text: $search, prompt: "Name or protocol")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    if job == nil {
                        if profile.subscriptionUpdated == nil {
                            Button { manage(.append) } label: {
                                Label("Add node", systemImage: "plus")
                            }.accessibilityIdentifier("local.append")
                        } else {
                            Button { manage(.copy) } label: {
                                Label("Make local copy", systemImage: "doc.on.doc")
                            }.accessibilityIdentifier("local.copy")
                        }
                    }
                }
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        onlyFavorites.toggle()
                    } label: {
                        Label("Favorites only", systemImage: onlyFavorites ? "star.fill" : "star")
                    }
                    .accessibilityIdentifier("nodes.favorites")
                    .accessibilityAddTraits(onlyFavorites ? .isSelected : [])
                    .disabled(job != nil)
                }
                ToolbarItem(placement: .primaryAction) {
                    if job == nil {
                        Menu {
                            Toggle("Group by region", isOn: $grouped)
                            Picker("Protocol", selection: $family) {
                                Text("All protocols").tag(nil as String?)
                                ForEach(families, id: \.self) { item in
                                    Text(verbatim: item).tag(Optional(item))
                                }
                            }.pickerStyle(.menu)
                            Picker("Sort nodes", selection: $order) {
                                Text("Original order").tag(NodeOrder.original)
                                Text("Name").tag(NodeOrder.name)
                                Text("Lowest latency").tag(NodeOrder.latency)
                            }
                        } label: {
                            Label("Filter and sort", systemImage: family != nil || grouped ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
                        }.accessibilityIdentifier("nodes.filter")
                    }
                }
            }
            .confirmationDialog("Test latency through \(pending.count) nodes?", isPresented: $confirming,
                                titleVisibility: .visible) {
                Button("Start testing") { start(pending) }
            } message: {
                Text("Each node will connect to www.apple.com over TLS. No system VPN will start.")
            }
            .task {
                samples = profile.latency
                while !Task.isCancelled {
                    now = Date()
                    do { try await Task.sleep(for: .seconds(15)) } catch { return }
                }
            }
            .onChange(of: profile.id) {
                job?.cancel()
                confirming = false
                confirmedToken = nil
                samples = profile.latency
                stopped = false
                issue = nil
                if let family, !families.contains(family) { self.family = nil }
            }
            .onChange(of: profile.latency) { _, new in if job == nil { samples = new } }
            .onDisappear { job?.cancel() }
            .onChange(of: scene) { _, phase in
                if phase == .background { job?.cancel() }
            }
        }
    }

    private func nodeRow(_ index: Int) -> some View {
        HStack(spacing: 10) {
            Button {
                if profile.selected != index { choose(index) }
            } label: {
                HStack {
                    Image(systemName: "checkmark").opacity(index == profile.selected ? 1 : 0)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 3) {
                        NodeTitle(name: profile.names[index], detail: profile.protocols[index])
                        if let history = profile.history[index] {
                            QualityLine(quality: NodeQuality(history, at: now))
                        }
                    }
                    Spacer(minLength: 0)
                }
                .frame(minHeight: 44)
                .contentShape(Rectangle())
            }
            .accessibilityIdentifier("nodes.choose.\(index)")
            .accessibilityAddTraits(index == profile.selected ? .isSelected : [])
            let favorite = profile.favorites.contains(index)
            Button { star(index, !favorite) } label: {
                Image(systemName: favorite ? "star.fill" : "star")
                    .foregroundStyle(favorite ? Color.routeAccent : Color.secondary)
                    .frame(minWidth: 44, minHeight: 44)
                    .contentShape(Rectangle())
            }
            .accessibilityLabel(favorite ? "Remove favorite" : "Add favorite")
            .accessibilityHint(Text(verbatim: profile.names[index]))
            .accessibilityAddTraits(favorite ? .isSelected : [])
            .accessibilityIdentifier("nodes.star.\(index)")
            if active.contains(index) {
                ProgressView().frame(minWidth: 44)
            } else {
                Button { confirm([index]) } label: {
                    Group {
                        if let sample = samples[index], sample.valid(at: now) {
                            VStack(alignment: .trailing, spacing: 2) {
                                if sample.milliseconds > 0 { Text("\(sample.milliseconds) ms").monospacedDigit() }
                                else { Text("Retry") }
                                Text(sample.date, style: .time).font(.caption2).foregroundStyle(Color.secondary)
                            }
                        } else {
                            Label("Test latency", systemImage: "speedometer").labelStyle(.iconOnly)
                        }
                    }
                    .frame(minWidth: 44, minHeight: 44)
                    .contentShape(Rectangle())
                }
                .accessibilityHint(Text(verbatim: profile.names[index]))
            }
        }
        .buttonStyle(.borderless)
        .disabled(job != nil)
        .swipeActions(edge: .trailing, allowsFullSwipe: false) { editingActions(index) }
        .contextMenu { editingActions(index) }
    }

    @ViewBuilder private func editingActions(_ index: Int) -> some View {
        if job == nil && profile.subscriptionUpdated == nil {
            Button { manage(.edit(index)) } label: { Label("Edit node", systemImage: "pencil") }
                .tint(.routeAccent)
            if profile.names.count > 1 {
                Button(role: .destructive) { manage(.remove(index)) } label: {
                    Label("Remove node", systemImage: "trash")
                }
            }
        }
    }

    private func confirm(_ indices: [Int]) {
        guard job == nil, !indices.isEmpty else { return }
        pending = indices
        confirmedToken = profile.id
        confirming = true
    }

    private func start(_ indices: [Int]) {
        guard job == nil, scene == .active, confirmedToken == profile.id else { return }
        finished = 0
        stopped = false
        issue = nil
        let token = profile.id
        job = Task {
            defer { active = []; job = nil; reload() }
            do {
                try await ProfileStore.shared.latencies(indices: indices, expected: profile.id, progress: { event in
                    guard !Task.isCancelled, confirmedToken == token else { return }
                    switch event {
                    case .started(let index):
                        active.insert(index)
                    case .finished(let index, let ms):
                        active.remove(index)
                        now = Date()
                        samples[index] = LatencySample(milliseconds: ms, date: now)
                        finished += 1
                    }
                })
            } catch is CancellationError {
                if confirmedToken == token { stopped = true }
            } catch ProfileError.stale {
                guard confirmedToken == token else { return }
                samples = [:]
                issue = "Profile changed. Close the list and reopen it."
            } catch {
                issue = "Unable to test. Unlock the device and retry."
            }
        }
    }
}
