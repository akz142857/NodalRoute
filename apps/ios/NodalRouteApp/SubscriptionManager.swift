import SwiftUI

struct SubscriptionManager: View {
    let profile: ProfileSummary
    let busy: Bool
    let failure: LocalizedStringKey?
    let perform: (ProfileStore.Action) -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scene
    @State private var rows: [SubscriptionRow]?
    @State private var problem = false
    @State private var request: SubscriptionRequest?
    @State private var removal: SubscriptionRow?
    @State private var renaming: UUID?
    @State private var name = ""
    @State private var reload = UUID()

    var body: some View {
        NavigationStack {
            List {
                if let failure { Label(failure, systemImage: "exclamationmark.triangle") }
                if problem {
                    Text("Couldn’t access the saved configuration. Check device storage and retry.")
                    Button("Retry loading") { reload = UUID() }
                } else if let rows {
                    if rows.isEmpty { Text("No subscriptions yet").foregroundStyle(.secondary) }
                    ForEach(rows) { row in subscription(row) }
                } else { ProgressView() }
                Section {
                    Button {
                        request = SubscriptionRequest(token: profile.id, updating: false)
                    } label: { Label("Add subscription", systemImage: "link.badge.plus") }
                } footer: {
                    Text("Checking or editing another subscription keeps your current profile. Automatic updates run for the current profile only.")
                }
            }
            .privacySensitive().redacted(reason: scene == .active ? [] : .privacy)
            .navigationTitle("Manage subscriptions").navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }.accessibilityIdentifier("subscriptions.done")
                }
            }
            .disabled(busy)
            .overlay { if busy { ProgressView() } }
            .task(id: profile.id.uuidString + reload.uuidString) {
                do {
                    let list = try await ProfileStore.shared.subscriptions(expected: profile.id)
                    guard !Task.isCancelled else { return }
                    rows = list
                    problem = false
                } catch { if !Task.isCancelled { problem = true } }
            }
            .sheet(item: $request, onDismiss: { reload = UUID() }) { item in
                SubscriptionSheet(request: item) { id, index, approved in
                    perform(.applySubscription(id, index, approveExtraction: approved))
                }
            }
            .confirmationDialog("Delete this profile, its versions and keys?",
                                isPresented: Binding(get: { removal != nil }, set: { if !$0 { removal = nil } }),
                                titleVisibility: .visible, presenting: removal) { row in
                Button("Delete this profile", role: .destructive) {
                    if row.id == profile.directory.active {
                        dismiss()
                        perform(.clear)
                    } else {
                        perform(.removeInactiveSubscription(row.id))
                    }
                }
            } message: { row in
                Text(verbatim: row.name).privacySensitive().redacted(reason: scene == .active ? [] : .privacy)
            }
            .alert("Rename profile", isPresented: Binding(get: { renaming != nil },
                                                         set: { if !$0 { renaming = nil } }),
                   presenting: renaming) { id in
                TextField("Profile name", text: $name)
                Button("Save") { perform(.rename(name, target: id)) }
                Button("Cancel", role: .cancel) {}
            }
        }
    }

    private func subscription(_ row: SubscriptionRow) -> some View {
        let current = row.id == profile.directory.active
        return Section {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(verbatim: row.name).font(.headline)
                    if let count = row.count {
                        Group {
                            if count == 1 { Text("1 node · v\(String(row.revision))") }
                            else { Text("\(count) nodes · v\(String(row.revision))") }
                        }.font(.subheadline).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if current {
                    HStack(spacing: 4) {
                        Image(systemName: "checkmark.circle.fill")
                        Text("Current")
                    }.font(.caption).foregroundStyle(.tint)
                }
                Menu {
                    if !current { Button("Use this profile") { perform(.activate(row.id)) } }
                    Button("Rename profile") { name = row.name; renaming = row.id }
                    if row.count != nil {
                        Button("Replace subscription URL") {
                            request = SubscriptionRequest(token: profile.id, updating: true, target: row.id,
                                                          profileName: row.name, editing: true)
                        }
                        Button("Delete this profile", role: .destructive) { removal = row }
                    }
                } label: {
                    Label("Edit subscription", systemImage: "ellipsis.circle").labelStyle(.iconOnly)
                        .frame(width: 44, height: 44)
                }.accessibilityIdentifier(current ? "subscription.current" : "subscription.other")
            }
            if let state = row.refresh {
                if let usage = state.usage { UsageView(usage: usage) }
                NavigationLink {
                    UpdateHistory(state: state)
                } label: {
                    LabeledContent("Update history") {
                        if let event = state.history?.first {
                            Text(event.title).foregroundStyle(event.outcome == .failed ? Color.red : Color.secondary)
                        } else if let checked = state.checked {
                            Text(checked, style: .date)
                        }
                    }
                }.accessibilityIdentifier("subscription.history")
            } else {
                Label("Subscription details unavailable. Reload the profile in Settings.", systemImage: "exclamationmark.triangle")
            }
            if row.count != nil {
                Button {
                    request = SubscriptionRequest(token: profile.id, updating: true, target: row.id, profileName: row.name)
                } label: {
                    Label("Update subscription", systemImage: "arrow.clockwise")
                }.accessibilityIdentifier("subscription.refresh")
            }
        }
    }
}

private extension RefreshEvent {
    var title: LocalizedStringKey {
        switch outcome {
        case .failed: "Failed"
        case .updated: "Saved"
        case .current: "Up to date"
        case .review: "Review needed"
        }
    }

    var source: LocalizedStringKey {
        switch origin {
        case .imported: "Imported"
        case .manual: "Manual check"
        case .automatic: "Automatic check"
        case .edited: "URL changed"
        case .restored: "Version restored"
        }
    }
}

struct UpdateHistory: View {
    let state: RefreshState
    var body: some View {
        let events = state.history ?? []
        List {
            Section {
                if events.isEmpty { Text("No update records yet").foregroundStyle(.secondary) }
                ForEach(events.indices, id: \.self) { index in
                    let event = events[index]
                    VStack(alignment: .leading, spacing: 6) {
                        LabeledContent { Text(event.title) } label: { Text(event.source).font(.headline) }
                        Text(event.date, format: .dateTime.year().month().day().hour().minute().second())
                            .foregroundStyle(.secondary).font(.subheadline)
                        if event.added + event.removed > 0 {
                            Text("\(event.added) added · \(event.removed) removed").font(.caption)
                        }
                    }.padding(.vertical, 4)
                }
            } footer: { Text("The last 12 checks and saved changes on this device. No links or node names are recorded.") }
        }.navigationTitle("Update history").navigationBarTitleDisplayMode(.inline)
    }
}

struct QualityLine: View {
    let quality: NodeQuality
    var body: some View {
        if !quality.samples.isEmpty {
            HStack(spacing: 5) {
                Text("\(quality.successes)/\(quality.samples.count) passed")
                if let score = quality.score { Text("Score \(score)/100") }
                if let median = quality.median { Text("Median \(median) ms") }
            }.font(.caption2).foregroundStyle(Color.secondary).monospacedDigit()
        }
    }
}

struct QualityHistory: View {
    let profile: ProfileSummary
    @Environment(\.scenePhase) private var scene
    var body: some View {
        TimelineView(.periodic(from: .now, by: 30)) { clock in
            let values = profile.history.mapValues { NodeQuality($0, at: clock.date) }
            let indices = profile.names.indices.filter { values[$0]?.samples.isEmpty == false }
            List {
                Section {
                    if indices.isEmpty { Text("No recent measurements").foregroundStyle(.secondary) }
                    ForEach(indices, id: \.self) { index in
                        if let quality = values[index] {
                            DisclosureGroup {
                                ForEach(quality.samples.indices, id: \.self) { i in
                                    let sample = quality.samples[i]
                                    HStack {
                                        Text(sample.date, format: .dateTime.month().day().hour().minute().second())
                                        Spacer()
                                        if sample.milliseconds > 0 { Text("\(sample.milliseconds) ms") }
                                        else { Text("Failed").foregroundStyle(.secondary) }
                                    }.font(.subheadline).monospacedDigit()
                                }
                            } label: {
                                VStack(alignment: .leading, spacing: 5) {
                                    Text(verbatim: profile.names[index])
                                    QualityLine(quality: quality)
                                }.padding(.vertical, 4)
                            }
                        }
                    }
                } footer: {
                    Text("Up to 6 tests per node in the last 7 days. Median latency uses successful tests only. These results do not verify a VPN connection.")
                }
            }
        }
        .privacySensitive().redacted(reason: scene == .active ? [] : .privacy)
        .navigationTitle("Node quality").navigationBarTitleDisplayMode(.inline)
    }
}
