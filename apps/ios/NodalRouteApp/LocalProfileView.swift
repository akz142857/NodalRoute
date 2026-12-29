import SwiftUI

struct LocalProfileView: View {
    let request: LocalRequest
    let reload: () -> Void
    let complete: (ProfileSummary) -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scene
    @State private var form = ManualNode()
    @State private var original: ManualNode?
    @State private var preview: LocalPreview?
    @State private var selected: Int?
    @State private var busy = true
    @State private var problem: LocalizedStringKey?
    @State private var needsReload = false
    @State private var task: Task<Void, Never>?
    private let store = ProfileStore.shared

    private var editable: Bool {
        switch request.intent {
        case .create, .append, .edit: true
        default: false
        }
    }

    private var title: LocalizedStringKey {
        switch request.intent {
        case .create, .append: "Add node"
        case .edit: "Edit node"
        case .remove: "Remove node"
        case .copy: "Make local copy"
        case .source(_, let replacing): replacing ? "Update from file" : "Import new profile"
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                if let problem {
                    Section {
                        Text(problem).foregroundStyle(.red).accessibilityIdentifier("local.error")
                        if needsReload {
                            Button("Reload saved profiles") { dismiss(); reload() }
                        }
                    }
                }
                if let preview { confirmation(preview) }
                else if editable && !needsReload && !busy { fields }
            }
            .overlay { if busy { ProgressView().padding().background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14)) } }
            .scrollDismissesKeyboard(.immediately)
            .disabled(busy)
            .privacySensitive()
            .opacity(scene == .active ? 1 : 0)
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    if editable, let preview, !needsReload {
                        Button("Back") {
                            self.preview = nil
                            problem = nil
                            Task { await store.discardLocal(preview.id) }
                        }.disabled(busy)
                    } else { Button("Cancel") { dismiss() }.disabled(busy) }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if let preview, !needsReload {
                        if case .remove = request.intent {
                            Button("Remove", role: .destructive) { save(preview) }
                                .disabled(busy || selected == nil).accessibilityIdentifier("local.remove")
                        } else {
                            Button("Save") { save(preview) }.disabled(busy || selected == nil).accessibilityIdentifier("local.save")
                        }
                    } else if editable && !needsReload {
                        Button("Review") {
                            busy = true
                            task = Task { await review() }
                        }.disabled(busy).accessibilityIdentifier("local.review")
                    }
                }
            }
        }
        .interactiveDismissDisabled(busy)
        .task {
            if case .edit(let i) = request.intent {
                do {
                    form = try await store.editableNode(at: i, expected: request.token)
                    original = form
                } catch { report(error); needsReload = true }
            } else if !editable { await review() }
            busy = false
        }
        .onDisappear {
            task?.cancel()
            form.secret = ""
            if let id = preview?.id { Task { await store.discardLocal(id) } }
        }
    }

    @ViewBuilder private var fields: some View {
        Section {
            Picker("Protocol", selection: $form.kind) {
                Text("Shadowsocks").tag(ManualNode.Kind.shadowsocks)
                Text("Trojan").tag(ManualNode.Kind.trojan)
                Text("VLESS").tag(ManualNode.Kind.vless)
                Text("VMess").tag(ManualNode.Kind.vmess)
                Text("Hysteria2").tag(ManualNode.Kind.hysteria2)
            }
            .onChange(of: form.kind) { _, _ in
                form.transport = .tcp
                form.vision = false
                form.secret = ""
            }
            TextField("Node name", text: $form.name).accessibilityIdentifier("local.name")
            TextField("Server address", text: $form.host).keyboardType(.URL)
                .accessibilityIdentifier("local.host")
            LabeledContent("Port") {
                TextField("Port", text: $form.port).keyboardType(.numberPad)
                    .multilineTextAlignment(.trailing).accessibilityIdentifier("local.port")
            }
            if form.kind == .shadowsocks {
                Picker("Cipher", selection: $form.method) {
                    ForEach(ManualNode.methods, id: \.self) { Text(verbatim: $0) }
                }
            }
            SecureField(form.kind == .vless || form.kind == .vmess ? "UUID" : "Password", text: $form.secret)
                .accessibilityIdentifier("local.secret")
        } footer: {
            if let original {
                if form.canKeepCredential(from: original) {
                    Text("Leave the credential blank to keep it.")
                } else {
                    Text("Enter the credential again to confirm the changed connection details.")
                }
            }
        }.textInputAutocapitalization(.never).autocorrectionDisabled()
        if form.kind != .shadowsocks {
            Section("TLS") {
                if form.kind == .hysteria2 {
                    LabeledContent("Transport", value: "QUIC")
                } else {
                    Picker("Transport", selection: $form.transport) {
                        Text("TCP").tag(ManualNode.Transport.tcp)
                        Text("WebSocket").tag(ManualNode.Transport.websocket)
                        if form.kind == .vless { Text("REALITY").tag(ManualNode.Transport.reality) }
                    }.onChange(of: form.transport) { _, value in
                        if value == .websocket { form.vision = false }
                    }
                }
                TextField("Server name (SNI)", text: $form.sni)
                if form.transport == .websocket {
                    TextField("WebSocket path", text: $form.path)
                    TextField("Host header", text: $form.wsHost)
                } else if form.kind == .vless {
                    Toggle("Vision", isOn: $form.vision)
                    if form.transport == .reality {
                        TextField("Public key", text: $form.publicKey)
                        TextField("Short ID (optional)", text: $form.shortID)
                        Picker("Fingerprint", selection: $form.fingerprint) {
                            ForEach(ManualNode.fingerprints, id: \.self) { Text(verbatim: $0) }
                        }
                    }
                }
            }.textInputAutocapitalization(.never).autocorrectionDisabled()
        }
    }

    @ViewBuilder private func confirmation(_ value: LocalPreview) -> some View {
        Section {
            if let removed = value.removedName { LabeledContent("Remove node", value: removed) }
            LabeledContent("Added", value: String(value.added))
            LabeledContent("Removed", value: String(value.removed))
            if case .copy = request.intent {
                Text("Copies nodes and routing into a new profile without subscriptions, automatic updates, favorites or test history.")
            }
            Text("Saving changes the selected profile. An active tunnel keeps its current settings until you reconnect.")
        }
        Section {
            if selected == nil {
                if case .remove = request.intent {
                    Label("Choose a replacement before removing the selected node.", systemImage: "arrow.triangle.swap")
                        .foregroundStyle(.orange)
                } else {
                    Text("The previous node could not be matched uniquely. Choose a node to continue.")
                        .foregroundStyle(.orange)
                }
            }
            ForEach(value.names.indices, id: \.self) { i in
                Button {
                    selected = i
                } label: {
                    HStack {
                        VStack(alignment: .leading) {
                            Text(verbatim: "\(i + 1). \(value.names[i])")
                            Text(verbatim: value.protocols[i]).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if selected == i { Image(systemName: "checkmark") }
                    }.contentShape(Rectangle())
                }
                .accessibilityIdentifier("local.node.\(i)")
                .accessibilityAddTraits(selected == i ? .isSelected : [])
            }
        } header: { Text("Selected node") }
    }

    private func review() async {
        problem = nil
        defer { busy = false }
        do {
            let value = try await store.reviewLocal(request, form: editable ? form : nil)
            guard !Task.isCancelled else { await store.discardLocal(value.id); return }
            selected = value.selection
            preview = value
        } catch { report(error) }
    }

    private func save(_ value: LocalPreview) {
        guard let selected, !busy else { return }
        busy = true
        problem = nil
        task = Task {
            defer { busy = false }
            do {
                let saved = try await store.applyLocal(value.id, selected: selected, expected: request.token)
                complete(saved)
                dismiss()
            } catch { report(error) }
        }
    }

    private func report(_ error: Error) {
        switch error {
        case let issue as NodeError: problem = issue.message
        case VPNFailure.selection:
            problem = "A group member changed or disappeared. Edit the group before updating this profile."
        case ProfileError.full: problem = "Up to eight profiles. Update an existing profile or delete one first."
        case ProfileError.stale, ProfileError.unconfirmed:
            needsReload = true
            problem = "The saved version needs to be reloaded. Retry before making changes."
        case ProfileError.keychain:
            needsReload = true
            problem = "Keychain unavailable. Unlock this device and retry."
        default: problem = "Couldn’t access the saved configuration. Check device storage and retry."
        }
    }
}
