import XCTest

final class PrivacyFlowTests: XCTestCase {
    #if DEBUG
    @MainActor
    func testLocalNodes() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        addUIInterruptionMonitor(withDescription: "Decline saving synthetic credentials") { alert in
            guard alert.staticTexts["Save Password?"].exists, alert.buttons["Not Now"].exists else { return false }
            alert.buttons["Not Now"].tap()
            return true
        }
        app.launch()
        func capture(_ name: String) {
            let shot = XCTAttachment(screenshot: app.screenshot())
            shot.name = name
            shot.lifetime = .keepAlways
            add(shot)
        }
        func dismissPasswordPrompt() {
            // iOS can present this prompt after the editor has closed.
            let system = XCUIApplication(bundleIdentifier: "com.apple.springboard")
            for owner in [system, app] {
                let decline = owner.buttons["Not Now"].firstMatch
                if decline.waitForExistence(timeout: 2), owner.staticTexts["Save Password?"].exists {
                    decline.tap()
                    XCTAssertTrue(decline.waitForNonExistence(timeout: 6))
                    return
                }
            }
        }
        func tap(_ button: String) {
            let item = app.buttons[button]
            XCTAssertTrue(item.waitForExistence(timeout: 12), button)
            if !item.wait(for: \.isHittable, toEqual: true, timeout: 2) { app.swipeUp() }
            XCTAssertTrue(item.wait(for: \.isHittable, toEqual: true, timeout: 6), button)
            XCTAssertTrue(item.wait(for: \.isEnabled, toEqual: true, timeout: 6), button)
            item.tap()
        }
        func fill(_ name: String) {
            let title = app.textFields["local.name"]
            XCTAssertTrue(title.waitForExistence(timeout: 10))
            title.tap()
            title.typeText(name)
            let address = app.textFields["local.host"]
            address.tap()
            address.typeText("example.test")
            let password = app.secureTextFields["local.secret"]
            password.tap()
            password.typeText("synthetic")
            tap("local.review")
        }
        tap("local.create")
        fill("Alpha")
        tap("local.save")
        XCTAssertTrue(app.buttons["local.save"].waitForNonExistence(timeout: 8))
        dismissPasswordPrompt()
        app.terminate()
        app.launch()
        XCTAssertTrue(app.tabBars.buttons["Nodes"].waitForExistence(timeout: 10))
        app.tabBars.buttons["Nodes"].tap()
        let one = app.buttons["nodes.choose.0"]
        XCTAssertTrue(one.waitForExistence(timeout: 10))
        XCTAssertTrue(one.label.contains("Alpha"))
        tap("local.append")
        fill("Beta")
        tap("local.node.1")
        tap("local.save")
        let two = app.buttons["nodes.choose.1"]
        XCTAssertTrue(two.waitForExistence(timeout: 10))
        XCTAssertTrue(two.isSelected)
        XCTAssertTrue(app.buttons["local.save"].waitForNonExistence(timeout: 8))
        dismissPasswordPrompt()
        XCTAssertTrue(two.wait(for: \.isHittable, toEqual: true, timeout: 6))
        tap("nodes.favorites")
        tap("nodes.reset")
        tap("nodes.star.0")
        XCTAssertTrue(app.buttons["nodes.star.0"].wait(for: \.isSelected, toEqual: true, timeout: 8))
        tap("nodes.favorites")
        XCTAssertTrue(two.waitForNonExistence(timeout: 8))
        tap("nodes.choose.0")
        XCTAssertTrue(one.wait(for: \.isSelected, toEqual: true, timeout: 8))
        XCTAssertFalse(two.exists)
        capture("Filtered selection")
        tap("nodes.favorites")
        tap("nodes.choose.1")
        XCTAssertTrue(two.wait(for: \.isSelected, toEqual: true, timeout: 8))
        XCTAssertTrue(two.wait(for: \.isHittable, toEqual: true, timeout: 6))
        two.press(forDuration: 1.2)
        tap("Remove node")
        let remove = app.buttons["local.remove"]
        XCTAssertTrue(remove.waitForExistence(timeout: 8))
        XCTAssertFalse(remove.isEnabled)
        tap("local.node.0")
        XCTAssertTrue(app.buttons["local.node.0"].wait(for: \.isSelected, toEqual: true, timeout: 6))
        XCTAssertTrue(remove.wait(for: \.isEnabled, toEqual: true, timeout: 6))
        remove.tap()
        XCTAssertTrue(two.waitForNonExistence(timeout: 10))
        XCTAssertTrue(one.isSelected)
        app.tabBars.buttons["Overview"].tap()
        XCTAssertTrue(app.buttons["profile.routing"].waitForExistence(timeout: 8))
        capture("Overview after removal")
        tap("profile.routing")
        tap("routing.dns")
        tap("DNS over TLS")
        let ips = app.textFields["routing.ips"]
        XCTAssertTrue(ips.waitForExistence(timeout: 8))
        XCTAssertFalse(app.buttons["routing.save"].isEnabled)
        ips.tap()
        ips.typeText("192.0.2.1")
        let endpoint = app.textFields["routing.endpoint"]
        endpoint.tap()
        endpoint.typeText("resolver.test")
        tap("routing.save")
        XCTAssertTrue(app.buttons["routing.save"].waitForNonExistence(timeout: 8))
        tap("profile.routing")
        XCTAssertTrue(ips.waitForExistence(timeout: 8))
        XCTAssertEqual(ips.value as? String, "192.0.2.1")
        XCTAssertEqual(endpoint.value as? String, "resolver.test")
        capture("Restored DNS")
    }
    #endif

    @MainActor
    func testDisclosureAndPreview() {
        let app = XCUIApplication()
        func capture(_ name: String) {
            let shot = XCTAttachment(screenshot: app.screenshot())
            shot.name = name
            shot.lifetime = .keepAlways
            add(shot)
        }
        for language in ["zh-Hans", "en"] {
            app.launchArguments = ["-AppleLanguages", "(\(language))", "-AppleLocale", language == "en" ? "en_US" : "zh_CN"]
            app.launch()
            let button = app.buttons["privacy.continue"]
            guard button.waitForExistence(timeout: 12) else { return XCTFail("Disclosure missing") }
            XCTAssertFalse(app.buttons["purchase.buy"].exists)
            XCTAssertFalse(app.buttons["vpn.connect"].exists)
            capture("disclosure-" + language)
            if language != "en" { app.terminate() }
        }
        let button = app.buttons["privacy.continue"]
        if !button.isHittable { app.swipeUp() }
        button.tap()
        let settings = app.tabBars.buttons["Settings"]
        guard settings.waitForExistence(timeout: 12) else { return XCTFail("Settings tab missing") }
        settings.tap()
        let help = app.buttons["licenses.help"]
        for _ in 0..<8 {
            if help.exists && help.isHittable { break }
            app.swipeUp()
        }
        guard help.isHittable else { return XCTFail("License page inaccessible") }
        help.tap()
        XCTAssertTrue(app.buttons["licenses.xray"].waitForExistence(timeout: 6))
        capture("licenses-en")
        app.tabBars.buttons["Overview"].tap()
        let demo = app.buttons["store.demo"]
        guard demo.waitForExistence(timeout: 10) else { return XCTFail("Demo missing") }
        capture("home-en")
        if !demo.isHittable { app.swipeUp() }
        demo.tap()
        XCTAssertTrue(app.staticTexts["Blocked by the domain rule"].waitForExistence(timeout: 6))
        app.switches.firstMatch.coordinate(withNormalizedOffset: CGVector(dx: 0.92, dy: 0.5)).tap()
        XCTAssertTrue(app.staticTexts["Default proxy route"].waitForExistence(timeout: 5))
        capture("rule-lab-en")
        app.terminate()
        app.launch()
        XCTAssertTrue(demo.waitForExistence(timeout: 10))
        XCTAssertFalse(button.exists)
    }
}
