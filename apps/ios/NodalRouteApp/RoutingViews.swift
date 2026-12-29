import SwiftUI

extension RoutingMode {
    var title: LocalizedStringKey {
        switch self {
        case .global: "Global"
        case .rule: "Rules"
        }
    }
}

extension MobileRule.Action {
    var title: LocalizedStringKey {
        switch self {
        case .proxy: "Default route"
        case .block: "Block"
        case .direct: "Direct"
        }
    }
    var icon: String {
        switch self {
        case .proxy: "arrow.triangle.branch"
        case .block: "hand.raised"
        case .direct: "arrow.up.right"
        }
    }
}

private extension MobileRule.Kind {
    var title: LocalizedStringKey {
        switch self {
        case .domain: "Exact domain"
        case .suffix: "Domain suffix"
        case .cidr: "IP range (CIDR)"
        case .port: "Port"
        }
    }
}

private struct RuleSummary: View {
    let rule: MobileRule
    let policy: RoutePolicy
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            if rule.kind == .port { Text("Port \(Int(rule.port))") }
            else { Text(verbatim: rule.value).lineLimit(2) }
            HStack(spacing: 7) {
                Text(rule.kind.title)
                if rule.network != .any { Text(verbatim: rule.network.rawValue.uppercased()) }
                if rule.port > 0 && rule.kind != .port { Text(verbatim: String(rule.port)) }
                if rule.action == .proxy, let name = policy.groupName(rule.group) {
                    Text(verbatim: name).bold()
                } else {
                    Text(rule.action.title).foregroundStyle(rule.action == .direct ? Color.orange : Color.primary)
                }
            }.font(.caption).foregroundStyle(Color.secondary)
        }
    }
}

private struct RuleEditor: View {
    @State var rule: MobileRule
    let groups: [RouteGroup]
    let apply: (MobileRule) -> Void
    @State private var port = ""
    @State private var invalid = false
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Picker("Match", selection: $rule.kind) {
                        ForEach(MobileRule.Kind.allCases, id: \.self) { Text($0.title).tag($0) }
                    }
                    .onChange(of: rule.kind) { _, kind in
                        if kind != .cidr && rule.action == .direct { rule.action = .block }
                        if kind == .port { rule.value = "" }
                    }
                    if rule.kind != .port {
                        TextField(rule.kind == .cidr ? "192.0.2.0/24" : "example.test", text: $rule.value)
                            .keyboardType(.asciiCapable).textInputAutocapitalization(.never).autocorrectionDisabled()
                            .accessibilityIdentifier("routing.value")
                    }
                    TextField(rule.kind == .port ? "Port" : "Port (optional)", text: $port)
                        .keyboardType(.numberPad).accessibilityIdentifier("routing.port")
                    Picker("Transport", selection: $rule.network) {
                        Text("Any").tag(MobileRule.Transport.any)
                        Text("TCP").tag(MobileRule.Transport.tcp)
                        Text("UDP").tag(MobileRule.Transport.udp)
                    }.pickerStyle(.segmented)
                } footer: {
                    if rule.kind == .cidr {
                        Text("Use an IPv4 or IPv6 network address with a prefix. A default route is not allowed.")
                    } else if rule.kind == .suffix {
                        Text("Matches the domain itself and its subdomains. Omit wildcards.")
                    }
                }
                Section {
                    Picker("Action", selection: $rule.action) {
                        ForEach(MobileRule.Action.allCases.filter { $0 != .direct || rule.kind == .cidr }, id: \.self) { action in
                            Label(action == .proxy && !groups.isEmpty ? "Route via" : action.title, systemImage: action.icon).tag(action)
                        }
                    }
                    if rule.action == .proxy && !groups.isEmpty { GroupPicker(groups: groups, selection: $rule.group) }
                } footer: {
                    if rule.action == .direct {
                        Text("Matching IP traffic bypasses your node and may reveal your network address. DNS on port 53 still uses the node.")
                    }
                }
                if invalid {
                    Label("Check the value and port. Use 1–65535 except 53. For CIDR, use the network address.",
                          systemImage: "exclamationmark.triangle")
                }
            }
            .privacySensitive().redacted(reason: phase == .active ? [] : .privacy)
            .navigationTitle("Edit rule").navigationBarTitleDisplayMode(.inline)
            .onAppear { port = rule.port == 0 ? "" : String(rule.port) }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") {
                        let number = UInt16(port)
                        guard port.isEmpty || (number ?? 0) > 0 else { invalid = true; return }
                        rule.port = number ?? 0
                        rule.value = rule.value.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard (try? RoutePolicy(mode: .rule, rules: [rule]).compile()) != nil else {
                            invalid = true
                            return
                        }
                        if rule.action != .proxy { rule.group = nil }
                        apply(rule)
                        dismiss()
                    }.accessibilityIdentifier("routing.done")
                }
            }
        }
    }
}

struct RoutingView: View {
    let profile: ProfileSummary
    let save: (RoutePolicy) async -> LocalizedStringKey?
    @State private var policy: RoutePolicy
    @State private var editing: MobileRule?
    @State private var issues = [RuleIssue]()
    @State private var directWarning = false
    @State private var saving = false
    @State private var saveFailure: LocalizedStringKey?
    @State private var discardChanges = false
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase

    init(profile: ProfileSummary, save: @escaping (RoutePolicy) async -> LocalizedStringKey?) {
        self.profile = profile
        self.save = save
        _policy = State(initialValue: profile.policy)
    }

    var body: some View {
        List {
            Section {
                Picker("Routing mode", selection: $policy.mode) {
                    ForEach(RoutingMode.allCases, id: \.self) { Text($0.title).tag($0) }
                }.pickerStyle(.segmented)
                Picker("DNS", selection: $policy.dns) {
                    ForEach(TunnelDNS.allCases, id: \.self) { Text(verbatim: $0.name).tag($0) }
                }.accessibilityIdentifier("routing.dns")
                .onChange(of: policy.dns) { _, mode in
                    policy.resolver = mode.configured ? ResolverEndpoint() : nil
                }
                if let resolver = Binding($policy.resolver) {
                    TextField("Resolver IPs, separated by commas", text: resolver.addresses)
                        .accessibilityIdentifier("routing.ips")
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                    if policy.dns != .custom {
                        TextField(policy.dns == .dot ? "TLS server name" : "https://dns.example/dns-query", text: resolver.endpoint)
                            .accessibilityIdentifier("routing.endpoint")
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                    }
                    if !resolver.wrappedValue.valid(for: policy.dns) {
                        Text("Enter one or two IP addresses. DoH needs an HTTPS URL without a query. DoT needs a hostname.")
                            .font(.footnote).foregroundStyle(.orange)
                    } else if policy.active.direct && policy.dns != .custom {
                        Text("Remove direct rules before using encrypted DNS.").foregroundStyle(.orange)
                    }
                } else {
                    Text(verbatim: policy.dns.servers.joined(separator: " · "))
                        .font(.footnote.monospacedDigit()).foregroundStyle(.secondary)
                }
            } header: {
                Text(verbatim: profile.directory.name)
            } footer: {
                if policy.dns == .dot || policy.dns == .doh {
                    Text("Encrypted DNS follows routing rules. Port 53 counters cannot verify it. Node names may use system DNS before connection.")
                } else {
                    Text("System DNS uses the default route. Port 53 takes priority. Node names may use system DNS before connection.")
                }
            }
            Section {
                NavigationLink {
                    GroupManager(profile: profile, policy: $policy)
                } label: {
                    LabeledContent {
                        Text(verbatim: policy.primary?.name ?? profile.names[profile.selected]).lineLimit(1)
                    } label: { Label("Policy groups", systemImage: "square.stack.3d.up") }
                }.accessibilityIdentifier("routing.groups")
                if policy.required.contains(where: { $0.strategy != .manual }) {
                    Toggle("Monitor automatic groups", isOn: Binding(get: { policy.monitor == true }, set: { policy.monitor = $0 }))
                    Text("While this app is open, test via www.apple.com every minute. Two failed checks can trigger a reconnect. Traffic may leave the tunnel during reconnection.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                if policy.mode == .rule {
                    NavigationLink {
                        RuleSetManager(profile: profile, policy: $policy)
                    } label: {
                        LabeledContent {
                            Text(verbatim: String(policy.sets.filter(\.enabled).count))
                        } label: { Label("Rule sets", systemImage: "list.bullet.rectangle") }
                    }.accessibilityIdentifier("routing.sets")
                    NavigationLink {
                        ConflictView(policy: policy, issues: issues)
                    } label: {
                        LabeledContent {
                            Text(verbatim: String(issues.count)).foregroundStyle(issues.isEmpty ? Color.secondary : Color.orange)
                        } label: { Label("Rule conflicts", systemImage: issues.isEmpty ? "checkmark.circle" : "exclamationmark.triangle") }
                    }.accessibilityIdentifier("routing.issues")
                }
                NavigationLink {
                    RuleLabView(policy: policy, draft: policy != profile.policy)
                } label: {
                    Label("Rule Lab", systemImage: "point.3.connected.trianglepath.dotted")
                }.accessibilityIdentifier("routing.lab")
            } footer: {
                if policy.mode == .global {
                    Text("Global mode uses the default route. Saved rules are inactive.")
                } else {
                    Text("The first matching rule wins. Unmatched traffic uses the default route.")
                }
            }
            if policy.mode == .rule {
                Section {
                    ForEach(policy.rules) { rule in
                        Button { editing = rule } label: {
                            HStack {
                                Image(systemName: rule.action.icon).foregroundStyle(.tint)
                                RuleSummary(rule: rule, policy: policy)
                                Spacer()
                                Image(systemName: "chevron.right").font(.caption).foregroundStyle(.tertiary)
                            }.contentShape(Rectangle())
                        }.buttonStyle(.plain)
                    }
                    .onDelete { policy.rules.remove(atOffsets: $0) }
                    .onMove { policy.rules.move(fromOffsets: $0, toOffset: $1) }
                    if policy.rules.count + policy.sets.flatMap(\.rules).count < RoutePolicy.limit {
                        Button { editing = MobileRule() } label: {
                            Label("Add rule", systemImage: "plus")
                        }.accessibilityIdentifier("routing.add")
                    } else { Text("64 rules saved. Remove a rule to add another.") }
                } header: {
                    HStack {
                        Text("Routing rules")
                        Spacer()
                        if !policy.rules.isEmpty { EditButton() }
                    }
                } footer: {
                    Text("When a domain rule needs a hostname, the tunnel checks HTTP, TLS or QUIC. If it cannot identify the host, it blocks the flow.")
                }
            }
            Section {
                LabeledContent("Default route", value: policy.primary?.name ?? profile.names[profile.selected])
            } footer: { Text("Saving creates a version. Reconnect to apply changes to a running tunnel.") }
        }
        .privacySensitive().redacted(reason: phase == .active ? [] : .privacy)
        .disabled(saving)
        .scrollDismissesKeyboard(.interactively)
        .safeAreaInset(edge: .bottom) {
            if let saveFailure {
                Label(saveFailure, systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(.red).padding().frame(maxWidth: .infinity).background(.bar)
            }
        }
        .navigationTitle("Routing and DNS").navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel") {
                    if policy != profile.policy { discardChanges = true } else { dismiss() }
                }.disabled(saving)
            }
            ToolbarItem(placement: .confirmationAction) {
                if saving { ProgressView() }
                else { Button("Save") {
                    if policy.active.direct { directWarning = true } else { submit() }
                }.disabled((policy == profile.policy && !profile.metadataDamaged) || (try? policy.dns.validate(policy.resolver, direct: policy.active.direct)) == nil)
                    .accessibilityIdentifier("routing.save") }
            }
        }
        .onChange(of: policy, initial: true) { _, updated in
            saveFailure = nil
            issues = updated.mode == .rule ? (try? updated.conflicts()) ?? [] : []
        }
        .interactiveDismissDisabled(saving || policy != profile.policy)
        .confirmationDialog("Discard routing changes?", isPresented: $discardChanges, titleVisibility: .visible) {
            Button("Discard changes", role: .destructive) { dismiss() }
            Button("Keep editing", role: .cancel) {}
        }
        .confirmationDialog("Direct rules bypass the selected node for matching IP traffic.", isPresented: $directWarning,
                            titleVisibility: .visible) {
            Button("Save direct rules") { submit() }
        }
        .sheet(item: $editing) { original in
            RuleEditor(rule: original, groups: policy.groups) { edited in
                if let index = policy.rules.firstIndex(where: { $0.id == edited.id }) {
                    policy.rules[index] = edited
                } else { policy.rules.append(edited) }
            }.tint(.routeAccent)
        }
    }

    private func submit() {
        guard !saving else { return }
        saving = true
        saveFailure = nil
        var draft = policy
        if !draft.required.contains(where: { $0.strategy != .manual }) { draft.monitor = nil }
        Task {
            saveFailure = await save(draft)
            saving = false
            if saveFailure == nil { dismiss() }
        }
    }
}

struct RuleLabView: View {
    let policy: RoutePolicy
    let draft: Bool
    @State private var target = ""
    @State private var port = "443"
    @State private var network = MobileRule.Transport.tcp
    @State private var trace: LabTrace?
    @State private var invalid = false
    @Environment(\.scenePhase) private var phase

    var body: some View {
        Form {
            Section {
                TextField("Domain or IP address", text: $target)
                    .keyboardType(.asciiCapable).textInputAutocapitalization(.never).autocorrectionDisabled()
                    .focused($focus, equals: .target).accessibilityIdentifier("lab.target")
                TextField("Port", text: $port).keyboardType(.numberPad).focused($focus, equals: .port).accessibilityIdentifier("lab.port")
                Picker("Transport", selection: $network) {
                    Text("TCP").tag(MobileRule.Transport.tcp)
                    Text("UDP").tag(MobileRule.Transport.udp)
                }.pickerStyle(.segmented)
                Button { predict() } label: {
                    Label("Simulate route", systemImage: "play.circle")
                }.accessibilityIdentifier("lab.predict")
                if invalid { Text("Enter a domain or IP without a URL scheme and a port from 1 to 65535.") }
            } header: {
                Text(draft ? "Unsaved policy" : "Saved policy")
            } footer: {
                Text("Offline prediction only. No DNS lookup, network request or query history.")
            }
            if let trace { result(trace) }
        }
        .scrollDismissesKeyboard(.interactively)
        .privacySensitive().redacted(reason: phase == .active ? [] : .privacy)
        .onChange(of: policy) { reset() }
        .onChange(of: target) { reset() }
        .onChange(of: port) { reset() }
        .onChange(of: network) { reset() }
        .navigationTitle("Rule Lab").navigationBarTitleDisplayMode(.inline)
    }

    private enum Field { case target, port }
    @FocusState private var focus: Field?

    private func reset() { trace = nil; invalid = false }

    private func predict() {
        focus = nil
        guard let number = UInt16(port), number > 0, let value = try? policy.predict(
            LabQuery(target: target, port: number, network: network)) else { invalid = true; return }
        trace = value
    }

    private func result(_ trace: LabTrace) -> some View {
        Section {
            LabeledContent("Routing mode") { Text(policy.mode.title) }
            LabeledContent("Predicted action") {
                if trace.action == "proxy", let name = policy.groupName(trace.index.flatMap { policy.effective.indices.contains($0) ? policy.effective[$0].group : nil }) {
                    Text(verbatim: name).bold()
                } else if let action = MobileRule.Action(rawValue: trace.action) { Text(action.title).bold() }
                else { Text("Requires runtime evidence") }
            }.accessibilityIdentifier("lab.result")
            if let index = trace.index, policy.effective.indices.contains(index) {
                LabeledContent("Matched rule") { Text("#\(index + 1)") }
                if let source = policy.sourceName(at: index) { LabeledContent("Rule set", value: source) }
                RuleSummary(rule: policy.effective[index], policy: policy)
            } else if trace.dnsGuard {
                Label("DNS protection", systemImage: "lock")
            } else if trace.action != "unknown" {
                Text("No matching rule. The default route applies.").foregroundStyle(.secondary)
            }
            LabeledContent("DNS") {
                if trace.dnsGuard { Text("Original destination via default route") }
                else if trace.literal { Text("Literal IP, no lookup") }
                else { Text(verbatim: policy.dns.name) }
            }
        } header: { Text("Prediction") } footer: {
            VStack(alignment: .leading, spacing: 4) {
                if trace.action == "proxy", policy.groupName(trace.index.flatMap { policy.effective.indices.contains($0) ? policy.effective[$0].group : nil }) != nil {
                    Text("The group member is selected when you connect.")
                }
                if trace.needsIP { Text("An earlier IP rule needs a DNS answer. Try the resolved IP separately.") }
                if trace.needsSniff && trace.literal {
                    Text("An earlier domain rule needs a hostname. Try the domain name. If the tunnel cannot identify it, the flow is blocked.")
                } else if trace.needsSniff { Text("The result depends on the hostname visible to the tunnel.") }
            }
        }
    }
}

private struct ConflictView: View {
    let policy: RoutePolicy
    let issues: [RuleIssue]

    private func title(_ kind: String) -> LocalizedStringKey {
        switch kind {
        case "duplicate": "Duplicate rule"
        case "conflict": "Earlier rule overrides this action"
        case "overlap": "Partial overlap with different actions"
        default: "Earlier rule already covers this match"
        }
    }

    var body: some View {
        List {
            Section {
                if issues.isEmpty { Label("No conflicts detected", systemImage: "checkmark.circle") }
                ForEach(issues) { issue in
                    VStack(alignment: .leading, spacing: 10) {
                        Text(title(issue.kind)).font(.headline)
                        ForEach([issue.earlier, issue.later], id: \.self) { index in
                            if policy.effective.indices.contains(index) {
                                HStack {
                                    Text("#\(index + 1)").monospacedDigit().foregroundStyle(.secondary)
                                    RuleSummary(rule: policy.effective[index], policy: policy)
                                }
                                if let source = policy.sourceName(at: index) { Text(verbatim: source).font(.caption) }
                            }
                        }
                    }.padding(.vertical, 5)
                }
            } footer: {
                Text("First match wins. Review the earlier rule or reorder your sets. One finding per affected rule. Domain to IP overlaps need DNS evidence.")
            }
        }.navigationTitle("Rule conflicts").navigationBarTitleDisplayMode(.inline)
    }
}
