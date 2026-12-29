// A separate helper links only the existing App-side Rust compiler.
import Foundation

struct Node: Decodable { let config: String }

@main enum Compile {
    static func main() throws {
        let args = CommandLine.arguments
        let credential = args[1] == "vless" ? "12345678-1234-4234-8234-123456789abc" : "lab-fixture"
        let transport = args[2] == "ws" ? "type=ws&path=%2Flab" : "type=tcp"
        let uri = "\(args[1])://\(credential)@127.0.0.1:\(args[3])?security=tls&sni=peer.test&\(transport)"
        let input = args[1] == "stdin" ? Array(FileHandle.standardInput.readDataToEndOfFile()) : Array(uri.utf8)
        let capacity = 64 * 1024
        var output = [UInt8](repeating: 0, count: capacity)
        let count = nr_ios_compile(input, input.count, 0, &output, capacity)
        guard count > 0 else { throw CocoaError(.fileReadCorruptFile) }
        let node = try JSONDecoder().decode(Node.self, from: Data(output.prefix(Int(count))))
        try Data(node.config.utf8).write(to: URL(fileURLWithPath: args[4]))
    }
}
