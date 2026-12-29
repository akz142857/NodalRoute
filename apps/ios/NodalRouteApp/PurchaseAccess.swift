#if NR_STORE
import Combine
import Foundation
import StoreKit

// The app is free for local profile management and Rule Lab. Only a new
// system tunnel requires a verified, non-consumable purchase.
@MainActor
final class PurchaseAccess: ObservableObject {
    static let shared = PurchaseAccess()
    static let identifier = "com.claycosmos.nodalroute.ios.unlock"
    enum State { case checking, locked, unlocked, unverified }
    enum Notice { case pending, cancelled, unavailable, failed, noPurchase, revoked }
    @Published private(set) var state = State.checking
    @Published private(set) var notice: Notice?
    @Published private(set) var product: Product?
    @Published private(set) var busy = false
    private var refreshID = UUID()
    var permitsStart: Bool { state == .unlocked }

    static func qualifies(id: String, bundle: String, nonConsumable: Bool, revoked: Bool, upgraded: Bool) -> Bool {
        id == identifier && bundle == Bundle.main.bundleIdentifier && nonConsumable && !revoked && !upgraded
    }

    private func valid(_ transaction: Transaction) -> Bool {
        Self.qualifies(id: transaction.productID, bundle: transaction.appBundleID,
                       nonConsumable: transaction.productType == .nonConsumable,
                       revoked: transaction.revocationDate != nil, upgraded: transaction.isUpgraded)
    }

    // Never persist a boolean entitlement. StoreKit supplies signed local
    // transactions offline. Ignore stale reads after purchases or revocations.
    private func currentState() async -> State {
        var next = State.locked
        for await result in Transaction.currentEntitlements {
            switch result {
            case .verified(let item) where valid(item): next = .unlocked
            case .unverified(let item, _) where item.productID == Self.identifier:
                if next != .unlocked { next = .unverified }
            default: break
            }
        }
        return next
    }

    func refresh(awaitingPurchase: Bool = false) async {
        let id = UUID()
        refreshID = id
        // A successful transaction may precede its appearance in the signed
        // entitlement list. Never grant access on the strength of a timer.
        let retries = awaitingPurchase ? 25 : 0
        for attempt in 0...retries {
            let next = await currentState()
            guard refreshID == id, !Task.isCancelled else { return }
            if next == .locked && attempt < retries {
                do { try await Task.sleep(for: .milliseconds(100)) } catch { return }
                guard refreshID == id else { return }
                continue
            }
            if state == .unlocked && next == .locked { notice = .revoked }
            state = awaitingPurchase && next == .locked ? .unverified : next
            if next == .unlocked { notice = nil }
            return
        }
    }

    func monitor() async {
        for await update in Transaction.updates {
            if Task.isCancelled { return }
            await process(update)
        }
    }

    private func process(_ result: VerificationResult<Transaction>) async {
        switch result {
        case .unverified(let item, _):
            guard item.productID == Self.identifier else { return }
            refreshID = UUID()
            state = .unverified
        case .verified(let item):
            guard item.productID == Self.identifier, item.appBundleID == Bundle.main.bundleIdentifier,
                  item.productType == .nonConsumable else { return }
            refreshID = UUID()
            if !valid(item) {
                state = .locked
                notice = .revoked
                await item.finish()
                return
            }
            state = .checking
            await refresh(awaitingPurchase: true)
            if permitsStart { await item.finish() }
        }
    }

    func loadProduct() async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        await refresh()
        guard !permitsStart, !Task.isCancelled else { return }
        product = try? await Product.products(for: [Self.identifier]).first {
            $0.id == Self.identifier && $0.type == .nonConsumable
        }
        if product == nil { notice = .unavailable }
        else if notice == .unavailable || notice == .pending { notice = nil }
    }

    func buy() async {
        guard !busy, let product, state == .locked else { return }
        busy = true
        notice = nil
        defer { busy = false }
        do {
            switch try await product.purchase() {
            case .success(let transaction): await process(transaction)
            case .pending: notice = .pending
            case .userCancelled: notice = .cancelled
            @unknown default: notice = .failed
            }
        } catch { notice = .failed }
    }

    func restore() async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            // Only an explicit button press can present Apple's account sheet.
            try await AppStore.sync()
            await refresh()
            if state == .locked { notice = .noPurchase }
        } catch { notice = .failed }
    }
}
#endif
