import SwiftUI
import UniformTypeIdentifiers

enum BackupOperation: String, Identifiable {
    case restore, export
    var id: String { rawValue }
    var title: LocalizedStringKey { self == .restore ? "Import encrypted profile" : "Export encrypted profile" }
}

private struct BackupDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.data] }
    let ciphertext: Data
    init(_ ciphertext: Data) { self.ciphertext = ciphertext }
    init(configuration: ReadConfiguration) throws { throw CocoaError(.fileReadUnsupportedScheme) }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: ciphertext)
    }
}

struct BackupView: View {
    let operation: BackupOperation
    let expected: UUID?
    let onImport: (ProfileSummary) -> Void
    @State private var desktop = false
    @State private var selection: DesktopSelection?
    @State private var row = 0
    @State private var password = ""
    @State private var confirm = ""
    @State private var document: BackupDocument?
    @State private var exporting = false
    @State private var picking = false
    @State private var url: URL?
    @State private var busy = false
    @State private var problem: LocalizedStringKey?
    @State private var preview: BackupPreview?
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scene

    var body: some View {
        NavigationStack {
            Form {
                if let preview {
                    Section("Import preview") {
                        LabeledContent("Nodes", value: String(preview.nodes))
                        LabeledContent("Routing mode") { Text(preview.mode.title) }
                        LabeledContent("DNS", value: preview.dns.name)
                        LabeledContent("Policy groups", value: String(preview.groups))
                        LabeledContent("Rule sets", value: String(preview.sets))
                        LabeledContent("Rules", value: String(preview.rules))
                        if preview.subscription { Label("Includes subscription address", systemImage: "link") }
                        if preview.direct {
                            Label("Contains direct IP rules. Review before connecting.", systemImage: "exclamationmark.triangle")
                                .foregroundStyle(.orange)
                        }
                    }
                    Section {
                        Button("Import as new profile") { run() }.accessibilityIdentifier("backup.import")
                    } footer: {
                        Text("The new profile will become selected. Existing profiles are kept. Automatic updates start off. No VPN will start.")
                    }
                } else if let selection {
                    Section("Desktop profile") {
                        Picker("Profile", selection: $row) {
                            ForEach(selection.names.indices, id: \.self) { i in
                                Text(verbatim: "\(i + 1). \(selection.names[i])").tag(i)
                            }
                        }
                        Button("Review") { run() }
                    }
                } else {
                    Section {
                        Toggle("Desktop encrypted backup", isOn: $desktop)
                            .onChange(of: desktop) {
                                password = ""
                                confirm = ""
                                url = nil
                                problem = nil
                            }
                        if desktop {
                            Text("Transfers nodes only. No subscription address, settings, rules or scripts. Import selects the first node. Desktop restore requires support for profile-only backups.")
                        }
                        if operation == .restore {
                            Button(url == nil ? "Choose encrypted file" : "Choose another file") { picking = true }
                                .accessibilityIdentifier("backup.pick")
                        }
                        SecureField("Backup password", text: $password).accessibilityIdentifier("backup.secret")
                        if operation == .export {
                            SecureField("Confirm password", text: $confirm).accessibilityIdentifier("backup.confirm")
                        }
                        Button(operation == .restore ? "Decrypt and preview" : "Encrypt and save") { run() }
                            .accessibilityIdentifier("backup.continue")
                    } footer: {
                        if desktop {
                            Text("Use a separate password of at least 12 characters. Desktop files up to 4 MiB are supported.")
                        } else if operation == .export {
                            Text("Use a separate password of at least 12 characters. It cannot be recovered. Includes credentials, favorites, subscription and rule sources. Excludes history and VPN sessions.")
                        } else {
                            Text("Choose a trusted .nrb file and enter its password. No network request is needed to verify the contents.")
                        }
                    }
                }
                if busy { ProgressView("Verifying…") }
                if let problem { Label(problem, systemImage: "exclamationmark.triangle").foregroundStyle(.red) }
            }
            .disabled(busy)
            .privacySensitive().redacted(reason: scene == .active ? [] : .privacy)
            .interactiveDismissDisabled(busy)
            .navigationTitle(operation.title).navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() }.disabled(busy) }
            }
            .onDisappear {
                password = ""
                confirm = ""
                if let selection { Task { await ProfileStore.shared.discardBackup(selection.id) } }
                if let preview { Task { await ProfileStore.shared.discardBackup(preview.id) } }
            }
            .fileImporter(isPresented: $picking, allowedContentTypes: [.data]) { result in
                if case .success(let selected) = result { url = selected; problem = nil }
                else if case .failure(let error) = result, (error as? CocoaError)?.code != .userCancelled { problem = NodeError.file.message }
            }
            .fileExporter(isPresented: $exporting, document: document, contentType: .data, defaultFilename: desktop ? "NodalRoute-desktop.json" : "NodalRoute.nrb") { result in
                document = nil
                if case .success = result { dismiss() }
                else if case .failure(let error) = result, (error as? CocoaError)?.code != .userCancelled {
                    problem = "Export failed. Check storage and try again."
                }
            }
        }
    }

    private func run() {
        guard !busy else { return }
        if preview == nil && selection == nil {
            guard operation != .restore || url != nil else { problem = "Choose encrypted file"; return }
            guard password.count >= 12, password.utf8.count <= 256, !password.allSatisfy(\.isWhitespace),
                  operation != .export || password.utf8.elementsEqual(confirm.utf8) else {
                problem = "Check the password and confirmation. Use 12 or more characters and up to 256 UTF-8 bytes."
                return
            }
        }
        problem = nil
        busy = true
        let secret = password
        password = ""
        confirm = ""
        Task {
            defer { busy = false }
            let store = ProfileStore.shared
            do {
                if let preview {
                    let newProfile = try await store.importBackup(preview.id, expected: expected)
                    onImport(newProfile)
                    dismiss()
                } else if let selection {
                    preview = try await store.desktopProfile(selection.id, row: row, expected: expected)
                    self.selection = nil
                } else if operation == .export, let expected {
                    document = BackupDocument(try await store.exportBackup(expected: expected, password: secret, desktop: desktop))
                    exporting = true
                } else if let url, desktop {
                    selection = try await store.reviewDesktop(.file(url), expected: expected, password: secret)
                } else if let url {
                    preview = try await store.reviewBackup(.file(url), password: secret, expected: expected)
                }
            } catch ProfileError.stale {
                problem = "The saved version needs to be reloaded. Retry before making changes."
            } catch ProfileError.full {
                problem = "Up to eight profiles. Update an existing profile or delete one first."
            } catch ProfileError.keychain {
                problem = "Keychain unavailable. Unlock this device and retry."
            } catch {
                problem = operation == .restore ? "Cannot import. Check the file, password and available storage." : "Export failed. Check storage and try again."
            }
        }
    }
}
