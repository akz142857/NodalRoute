#if NR_STORE
import XCTest
import StoreKit
import StoreKitTest

@MainActor
final class PurchaseTests: XCTestCase {
    func testInvalidClaims() async throws {
        let bundle = try XCTUnwrap(Bundle.main.bundleIdentifier)
        let id = PurchaseAccess.identifier
        XCTAssertTrue(PurchaseAccess.qualifies(id: id, bundle: bundle, nonConsumable: true, revoked: false, upgraded: false))
        XCTAssertFalse(PurchaseAccess.qualifies(id: id, bundle: "other", nonConsumable: true, revoked: false, upgraded: false))
        XCTAssertFalse(PurchaseAccess.qualifies(id: "other", bundle: bundle, nonConsumable: true, revoked: false, upgraded: false))
        XCTAssertFalse(PurchaseAccess.qualifies(id: id, bundle: bundle, nonConsumable: false, revoked: false, upgraded: false))
        XCTAssertFalse(PurchaseAccess.qualifies(id: id, bundle: bundle, nonConsumable: true, revoked: true, upgraded: false))
        XCTAssertFalse(PurchaseAccess.qualifies(id: id, bundle: bundle, nonConsumable: true, revoked: false, upgraded: true))
    }

    func testLocalPurchaseAndRefund() async throws {
        let session = try SKTestSession(configurationFileNamed: "Unlock")
        session.resetToDefaultState()
        session.clearTransactions()
        session.disableDialogs = true
        defer { session.clearTransactions() }
        let access = PurchaseAccess()
        XCTAssertFalse(access.permitsStart)
        let purchase = try await session.buyProduct(identifier: PurchaseAccess.identifier)
        XCTAssertEqual(purchase.environment, .xcode)
        XCTAssertEqual(purchase.productID, PurchaseAccess.identifier)
        XCTAssertEqual(purchase.appBundleID, Bundle.main.bundleIdentifier)
        await access.refresh(awaitingPurchase: true)
        guard access.permitsStart else { return XCTFail("Signed entitlement missing: \(access.state)") }
        await purchase.finish()
        let cold = PurchaseAccess()
        await cold.refresh()
        XCTAssertTrue(cold.permitsStart)
        try session.refundTransaction(identifier: UInt(purchase.id))
        for _ in 0..<25 {
            await cold.refresh()
            if !cold.permitsStart { break }
            try await Task.sleep(for: .milliseconds(100))
        }
        XCTAssertEqual(cold.state, .locked)
        XCTAssertEqual(cold.notice, .revoked)
    }
}
#endif
