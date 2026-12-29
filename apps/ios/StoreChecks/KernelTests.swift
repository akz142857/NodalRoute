#if NR_STORE && targetEnvironment(simulator)
import XCTest
import CryptoKit

// Exercise the staged iOS archive, including its restricted Darwin bindings,
// without a VPN manager, an endpoint or a real network interface.
final class KernelTests: XCTestCase {
    func testSourceOffer() throws {
        let archive = try XCTUnwrap(Bundle.main.url(forResource: "Xray-MPL", withExtension: "zip"))
        let offer = try XCTUnwrap(Bundle.main.url(forResource: "SourceOffer", withExtension: "txt"))
        let bytes = try Data(contentsOf: archive)
        let digest = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
        XCTAssertTrue(bytes.starts(with: [0x50, 0x4b, 0x03, 0x04]))
        XCTAssertTrue(try String(contentsOf: offer, encoding: .utf8).contains("SHA-256 " + digest))
        XCTAssertNil(Bundle.main.url(forResource: "NodalRoute-Xray-source", withExtension: "zip"))
    }

    func testDualStackMemoryChannel() throws {
        for _ in 0..<3 {
            let token = NRM0Start()
            guard token != 0 else { return XCTFail("Memory engine did not start") }
            defer { XCTAssertEqual(NRM0Stop(token), 0) }
            for family: Int32 in [4, 6] {
                var packet = [UInt8](repeating: 0, count: 1280)
                let n = Int(NRM0Fixture(family, &packet, 1280))
                guard (1...1280).contains(n) else { return XCTFail("Bad fixture") }
                var batch = [UInt8(n >> 8), UInt8(truncatingIfNeeded: n)] + Array(packet.prefix(n))
                let size = Int32(batch.count)
                XCTAssertEqual(NRM0Send(token, &batch, size), 0)
                var response = [UInt8](repeating: 0, count: 10256)
                let received = Int(NRM0Receive(token, &response, 10256, 2000))
                guard (7...response.count).contains(received) else { return XCTFail("Missing DNS answer") }
                XCTAssertEqual(Int(response[0]) * 256 + Int(response[1]), received - 2)
                XCTAssertEqual(Int32(response[2] >> 4), family)
                XCTAssertEqual(Array(response.prefix(received).suffix(4)), [192, 0, 2, 42])
            }
        }
    }
}
#endif
