import SwiftUI

extension RouteGroup.Strategy {
    var title: LocalizedStringKey {
        switch self {
        case .manual: "Manual"
        case .quality: "Historical quality"
        case .fastest: "Lowest latency"
        case .fallback: "First available"
        }
    }
}

struct GroupPicker: View {
    let groups: [RouteGroup]
    @Binding var selection: UUID?

    var body: some View {
        Picker("Route via", selection: $selection) {
            Text("Default route").tag(nil as UUID?)
            ForEach(groups) { Text(verbatim: $0.name).tag(Optional($0.id)) }
        }
    }
}

struct GroupManager: View {
    let profile: ProfileSummary
    @Binding var policy: RoutePolicy
    @State private var editing: RouteGroup?
    @State private var inUse = false

    var body: some View {
        List {
            Section {
                Picker("Default route", selection: $policy.defaultGroup) {
                    Text(verbatim: profile.names[profile.selected]).tag(nil as UUID?)
                    ForEach(policy.groups) { Text(verbatim: $0.name).tag(Optional($0.id)) }
                }
            } footer: {
                Text("The default route handles DNS and unmatched traffic. Set it to a node to follow the node list selection.")
            }
            if !policy.groups.isEmpty {
                Section {
                    NavigationLink {
                        GroupHealth(profile: profile, groups: policy.groups)
                    } label: {
                        Label("Group health", systemImage: "waveform.path.ecg")
                    }.accessibilityIdentifier("groups.health")
                }
            }
            Section {
                ForEach(policy.groups) { group in
                    Button { editing = group } label: {
                        HStack {
                            VStack(alignment: .leading) {
                                Text(verbatim: group.name)
                                Text(group.strategy.title).font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(verbatim: String(group.members.count))
                            if group.id == policy.defaultGroup { Image(systemName: "checkmark") }
                        }.contentShape(Rectangle())
                    }.buttonStyle(.plain)
                }.onDelete { offsets in
                    let references = Set((policy.rules + policy.sets.flatMap(\.rules)).compactMap(\.group))
                    guard offsets.allSatisfy({ !references.contains(policy.groups[$0].id) && policy.groups[$0].id != policy.defaultGroup })
                    else { inUse = true; return }
                    policy.groups.remove(atOffsets: offsets)
                }
                if policy.groups.count < 4 {
                    Button { editing = RouteGroup() } label: {
                        Label("Add group", systemImage: "plus")
                    }.accessibilityIdentifier("groups.add")
                }
            } footer: {
                Text("Up to four groups and eight distinct nodes. Active automatic groups test their members via www.apple.com at connection time. No reachable member stops startup.")
            }
        }
        .alert("Group in use", isPresented: $inUse) {
            Button("OK") {}
        } message: { Text("Change the default route and any rules or rule sets using this group before deleting it.") }
        .navigationTitle("Policy groups").navigationBarTitleDisplayMode(.inline)
        .sheet(item: $editing) { value in
            GroupEditor(profile: profile, policy: $policy, group: value)
        }
    }
}

private struct GroupEditor: View {
    let profile: ProfileSummary
    @Binding var policy: RoutePolicy
    @State var group: RouteGroup
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @State private var invalid = false

    var body: some View {
        NavigationStack {
            List {
                Section {
                    TextField("Group name", text: $group.name).autocorrectionDisabled().accessibilityIdentifier("group.name")
                    Picker("Strategy", selection: $group.strategy) {
                        ForEach(RouteGroup.Strategy.allCases, id: \.self) { Text($0.title).tag($0) }
                    }
                } footer: {
                    switch group.strategy {
                    case .manual: Text("Uses the first member. Reorder to change the fixed node.")
                    case .fallback: Text("Uses the first member that passes the connection test, in list order.")
                    case .quality: Text("Ranks reachable nodes by success rate, latency, jitter and stability. Uses latency until each has enough samples.")
                    case .fastest: Text("Uses the lowest successful latency. Ties follow list order.")
                    }
                }
                if invalid { Text("Use a unique name up to 64 bytes and select members. Groups can share up to eight distinct nodes.") }
                if !group.members.isEmpty {
                    Section {
                        ForEach(group.members, id: \.self) { i in Text(verbatim: profile.names[i]) }
                            .onMove { group.members.move(fromOffsets: $0, toOffset: $1) }
                            .onDelete { group.members.remove(atOffsets: $0) }
                    } header: { HStack { Text("Members"); Spacer(); EditButton() } }
                }
                Section("Available nodes") {
                    ForEach(profile.names.indices.filter { !group.members.contains($0) }, id: \.self) { index in
                        Button { group.members.append(index) } label: {
                            HStack {
                                Image(systemName: "plus.circle")
                                Text(verbatim: profile.names[index]).foregroundStyle(.primary)
                            }
                        }.accessibilityIdentifier("member.\(index)")
                    }
                }
            }
            .navigationTitle("Edit group").navigationBarTitleDisplayMode(.inline)
            .privacySensitive().redacted(reason: phase == .active ? [] : .privacy)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") {
                        group.name = group.name.trimmingCharacters(in: .whitespacesAndNewlines)
                        let others = policy.groups.filter { $0.id != group.id }
                        guard !group.name.isEmpty, group.name.utf8.count <= 64, !group.members.isEmpty,
                              !others.contains(where: { $0.name.lowercased() == group.name.lowercased() }),
                              Set(others.flatMap(\.members) + group.members).count <= 8 else { invalid = true; return }
                        if let i = policy.groups.firstIndex(where: { $0.id == group.id }) { policy.groups[i] = group }
                        else { policy.groups.append(group) }
                        dismiss()
                    }.accessibilityIdentifier("group.done")
                }
            }
        }
    }
}

struct RuleSetManager: View {
    let profile: ProfileSummary
    @Binding var policy: RoutePolicy
    @State private var editing: MobileRuleSet?
    @Environment(\.scenePhase) private var phase

    private func check(_ item: MobileRuleSet) -> RuleCheck? {
        profile.policy.sets.contains(item) ? profile.ruleChecks[item.id] : nil
    }

    @ViewBuilder private func status(_ item: MobileRuleSet) -> some View {
        if let result = check(item) {
            HStack {
                if result.pending != nil { Text("Review changes").foregroundStyle(.orange) }
                if result.outcome == .failed { Text("Update failed").foregroundStyle(.red) }
                if result.outcome == .updated { Text("Updated") }
                if result.outcome == .current { Text("Up to date") }
                Text(result.checked, style: .relative)
            }.font(.caption)
        }
    }

    var body: some View {
        List {
            Section {
                ForEach($policy.sets) { $item in
                    HStack {
                        Button { editing = item } label: {
                            VStack(alignment: .leading, spacing: 5) {
                                Text(verbatim: item.name)
                                status(item)
                                HStack {
                                    Text(verbatim: String(item.rules.count))
                                    if let first = item.rules.first {
                                        Text(first.action.title)
                                        if first.action == .proxy, let name = policy.groupName(first.group) { Text(verbatim: name) }
                                    }
                                    if item.address != nil { Image(systemName: "arrow.down.circle") }
                                }.font(.caption).foregroundStyle(.secondary)
                            }.frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
                        }.buttonStyle(.plain)
                        Toggle("Enabled", isOn: $item.enabled).labelsHidden().fixedSize()
                    }
                }
                .onDelete { policy.sets.remove(atOffsets: $0) }
                .onMove { policy.sets.move(fromOffsets: $0, toOffset: $1) }
                if policy.sets.count < 8 {
                    Button { editing = MobileRuleSet() } label: {
                        Label("Add rule set", systemImage: "plus")
                    }.accessibilityIdentifier("sets.add")
                }
            } footer: {
                Text("Enabled sets run in order after individual rules. The 64-rule limit includes disabled sets. Tap a set to edit or update it.")
            }
        }
        .navigationTitle("Rule sets").navigationBarTitleDisplayMode(.inline)
        .toolbar { if !policy.sets.isEmpty { EditButton() } }
        .privacySensitive().redacted(reason: phase == .active ? [] : .privacy)
        .sheet(item: $editing) { item in RuleSetEditor(policy: $policy, item: item, check: check(item)) }
    }
}

private struct RuleSetEditor: View {
    @Binding var policy: RoutePolicy
    @State var item: MobileRuleSet
    let check: RuleCheck?
    @State private var initialized = false
    @State private var source = ""
    @State private var address = ""
    @State private var action = MobileRule.Action.block
    @State private var group: UUID?
    @State private var problem: LocalizedStringKey?
    @State private var download: Task<Void, Never>?
    @State private var preview: MobileRuleSet?
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Rule set name", text: $item.name).autocorrectionDisabled().accessibilityIdentifier("set.name")
                    Picker("Action", selection: $action) {
                        Text("Block").tag(MobileRule.Action.block)
                        Text("Route via").tag(MobileRule.Action.proxy)
                    }
                    if action == .proxy { GroupPicker(groups: policy.groups, selection: $group) }
                }
                Section {
                    SecureField("Optional HTTPS source", text: $address).keyboardType(.URL)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        .onChange(of: address) { _, updated in
                            guard initialized, updated != (item.address ?? "") else { return }
                            item.interval = nil
                            item.appendBlocks = nil
                        }
                    if let host = (try? SubscriptionSource.validatedURL(address))?.host {
                        LabeledContent("Rule set host", value: host)
                    }
                    if item.address != nil && address != item.address && item.interval == nil {
                        Text("Changing the source pauses automatic updates. Review the new source before enabling them again.")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                    if !address.isEmpty {
                        Button("Download preview") { fetch() }
                        if let pending = check?.pending, address == item.address, source != pending {
                            Button("Review changes") {
                                do {
                                    let rows = try MobileRuleSet.parse(pending, action: action, group: action == .proxy ? group : nil)
                                    preview = MobileRuleSet(rules: rows)
                                } catch { problem = "Check the optional HTTPS address, matcher syntax and 64-rule limit. Port 53 is reserved." }
                            }.accessibilityIdentifier("set.review")
                        }
                        Picker("Automatic updates", selection: Binding(get: { item.interval ?? .off },
                                 set: { item.interval = $0 == .off ? nil : $0 })) {
                            ForEach(RefreshInterval.allCases, id: \.self) { interval in
                                switch interval {
                                case .off: Text("Off").tag(interval)
                                case .hourly: Text("Every hour").tag(interval)
                                default: Text("Every \(interval.rawValue) hours").tag(interval)
                                }
                            }
                        }
                        if item.interval != nil, action == .block {
                            Toggle("Apply safe block additions", isOn: Binding(get: { item.appendBlocks == true },
                                   set: { item.appendBlocks = $0 ? true : nil }))
                        }
                        if address == item.address, let result = check, let due = item.nextCheck(after: result) {
                            LabeledContent("Next check") { Text(due, format: .dateTime.month().day().hour().minute()) }
                        }
                    }
                } footer: { Text("Checks run while this profile is active in the foreground and the tunnel is idle. Only conflict-free blocks appended at the end can be applied automatically. Review other changes before saving.") }
                Section {
                    TextEditor(text: $source).font(.body.monospaced()).frame(minHeight: 150)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().accessibilityIdentifier("set.text")
                } header: { Text("One matcher per line") } footer: {
                    Text(verbatim: "DOMAIN,example.test\nDOMAIN-SUFFIX,example.test\nIP-CIDR,192.0.2.0/24\nDST-PORT,443")
                }
            }
            .disabled(download != nil)
            .safeAreaInset(edge: .bottom) {
                if download != nil {
                    HStack { ProgressView(); Button("Cancel download") { download?.cancel() } }.padding().background(.regularMaterial)
                } else if let problem {
                    Text(problem).font(.footnote).foregroundStyle(.red).padding().background(.regularMaterial)
                }
            }
            .navigationTitle("Edit rule set").navigationBarTitleDisplayMode(.inline)
            .privacySensitive().redacted(reason: phase == .active ? [] : .privacy)
            .onAppear {
                guard !initialized else { return }
                initialized = true
                source = item.text
                address = item.address ?? ""
                action = item.rules.first?.action ?? .block
                group = item.rules.first?.group
            }
            .onDisappear { download?.cancel() }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { download?.cancel(); dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { submit() }.disabled(download != nil).accessibilityIdentifier("set.done")
                }
            }
            .sheet(item: $preview) { candidate in
                NavigationStack {
                    RuleDifferenceView(original: source, proposed: candidate.text)
                        .navigationTitle("Download preview").navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) { Button("Cancel") { preview = nil } }
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Use rules") { source = candidate.text; preview = nil }
                        }
                    }
                }
            }
        }
    }

    private func fetch() {
        guard download == nil else { return }
        problem = nil
        download = Task {
            defer { download = nil }
            do {
                let url = try SubscriptionSource.validatedURL(address)
                let response = try await SubscriptionClient.download(url, configuration: .ephemeral, limit: MobileRuleSet.byteLimit)
                try Task.checkCancellation()
                guard let text = String(data: response.data, encoding: .utf8) else { throw NodeError.invalid }
                let rows = try MobileRuleSet.parse(text, action: action, group: action == .proxy ? group : nil)
                preview = MobileRuleSet(rules: rows)
            } catch is CancellationError { }
              catch { problem = "Download or validation failed. Check the HTTPS address and rule format. Redirects are blocked." }
        }
    }

    private func submit() {
        item.name = item.name.trimmingCharacters(in: .whitespacesAndNewlines)
        let others = policy.sets.filter { $0.id != item.id }
        guard !item.name.isEmpty, item.name.utf8.count <= 64,
              !others.contains(where: { $0.name.lowercased() == item.name.lowercased() }) else {
            problem = "Choose a unique nonempty name up to 64 UTF-8 bytes."
            return
        }
        do {
            item.address = address.isEmpty ? nil : try SubscriptionSource.validatedURL(address).absoluteString
            if item.address == nil { item.interval = nil }
            if item.interval == nil || action != .block { item.appendBlocks = nil }
            if source != item.text || action != item.rules.first?.action || (action == .proxy && group != item.rules.first?.group) || item.rules.isEmpty {
                item.rules = try MobileRuleSet.parse(source, action: action, group: action == .proxy ? group : nil)
            }
            guard policy.rules.count + others.flatMap(\.rules).count + item.rules.count <= RoutePolicy.limit else { throw NodeError.limit }
            if let i = policy.sets.firstIndex(where: { $0.id == item.id }) { policy.sets[i] = item }
            else { policy.sets.append(item) }
            dismiss()
        } catch {
            problem = "Check the optional HTTPS address, matcher syntax and 64-rule limit. Port 53 is reserved."
        }
    }
}

private struct RuleDifferenceView: View {
    let original: String
    let proposed: String
    @Environment(\.scenePhase) private var phase

    var body: some View {
        let diff = RuleDiff(old: original, new: proposed)
        List {
            if diff.added.isEmpty && diff.removed.isEmpty && !diff.reordered { Text("No rule changes") }
            if diff.reordered { Label("Order changed", systemImage: "arrow.up.arrow.down") }
            if !diff.removed.isEmpty {
                Section("Removed") {
                    ForEach(diff.removed.indices, id: \.self) { i in
                        Label(diff.removed[i], systemImage: "minus.circle").foregroundStyle(.red)
                    }
                }
            }
            if !diff.added.isEmpty {
                Section("Added") {
                    ForEach(diff.added.indices, id: \.self) { i in
                        Label(diff.added[i], systemImage: "plus.circle").foregroundStyle(.green)
                    }
                }
            }
            Section("Proposed order") { Text(verbatim: proposed).font(.body.monospaced()) }
        }.privacySensitive().redacted(reason: phase == .active ? [] : .privacy)
    }
}

private struct GroupHealth: View {
    let profile: ProfileSummary
    let groups: [RouteGroup]
    @State private var samples: [Int: LatencySample] = [:]
    @State private var history: [Int: [LatencySample]] = [:]
    @State private var running: Task<Void, Never>?
    @State private var confirm = false
    @State private var failed = false
    @Environment(\.scenePhase) private var phase

    var body: some View {
        TimelineView(.periodic(from: .now, by: 15)) { tick in
            let valid = samples.filter { $0.value.valid(at: tick.date) }.mapValues(\.milliseconds)
            let scores = history.compactMapValues { NodeQuality($0, at: tick.date).score }
            List {
                Section {
                    if running == nil {
                        Button("Check all members") { confirm = true }.accessibilityIdentifier("groups.check")
                    } else {
                        ProgressView()
                        Button("Cancel") { running?.cancel() }
                    }
                    if failed { Text("Health check stopped. Reopen the saved profile and retry.") }
                } footer: {
                    Text("Tests use the current network and do not change the tunnel. A healthy fastest-group member is kept on reconnect unless another is at least 30 ms and 20% faster.")
                }
                ForEach(groups) { group in
                    Section {
                        let choice = try? group.resolve(valid, scores: scores)
                        ForEach(group.members, id: \.self) { index in
                            HStack {
                                Text(verbatim: profile.names[index])
                                Spacer()
                                if let ms = valid[index] {
                                    if ms > 0 { Text(verbatim: "\(ms) ms").monospacedDigit() }
                                    else { Text("Unreachable").foregroundStyle(.red) }
                                } else { Text("Not tested").foregroundStyle(.secondary) }
                                if running == nil && !failed && choice == index && group.members.allSatisfy({ valid[$0] != nil }) && (valid[index] ?? 0) > 0 {
                                    Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                                        .accessibilityLabel("Preferred member")
                                }
                            }
                        }
                    } header: { Text(verbatim: group.name) }
                }
            }
        }
        .privacySensitive().redacted(reason: phase == .active ? [] : .privacy)
        .navigationTitle("Group health").navigationBarTitleDisplayMode(.inline)
        .task {
            samples = profile.latency
            history = profile.history
            await reloadSamples()
        }
        .onDisappear { running?.cancel() }
        .onChange(of: phase) { if phase != .active { running?.cancel() } }
        .confirmationDialog("Check all members", isPresented: $confirm) {
            Button("Start tests") { test() }
        } message: { Text("Each node will connect to www.apple.com over TLS. No system VPN will start.") }
    }

    private func test() {
        guard running == nil, phase == .active else { return }
        failed = false
        let indices = Set(groups.flatMap(\.members)).sorted()
        running = Task {
            defer { running = nil }
            do {
                try await ProfileStore.shared.latencies(indices: indices, expected: profile.id, progress: { event in
                    if case .finished(let index, let ms) = event {
                        samples[index] = LatencySample(milliseconds: ms, date: Date())
                    }
                })
            } catch is CancellationError { }
              catch { failed = true }
            await reloadSamples()
        }
    }

    private func reloadSamples() async {
        do {
            let latest = try await ProfileStore.shared.currentSummary(expected: profile.id)
            samples = latest.latency
            history = latest.history
        } catch { failed = true }
    }
}
