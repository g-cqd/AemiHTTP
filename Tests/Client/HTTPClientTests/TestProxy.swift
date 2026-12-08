//
//  TestProxy.swift
//  HTTPClientTests
//
//  A minimal proxy on 127.0.0.1 for client tests, recording what each client asked it: HTTP
//  `CONNECT` tunnels and absolute-form requests (answered by the proxy itself), or SOCKS5 tunnels,
//  each optionally demanding credentials. Tunnels are relayed to the real target.
//

internal import HTTPTestSupport
internal import HTTPTransport
internal import Synchronization

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#endif

/// A recording HTTP or SOCKS5 proxy for loopback tests.
final class TestProxy: Sendable {
    enum Mode: Sendable {
        case http
        case socks5
    }

    let mode: Mode
    let credentials: (user: String, password: String)?
    /// Names this proxy resolves itself (to reach a loopback server under a non-loopback name).
    let names: [String: String]
    /// What each client asked, in order: `CONNECT host:port`, `GET http://…`, `SOCKS5 host:port`.
    let requests = Mutex<[String]>([])
    private let transport: any ServerTransport

    private init(
        mode: Mode,
        credentials: (user: String, password: String)?,
        names: [String: String],
        transport: any ServerTransport
    ) {
        self.mode = mode
        self.credentials = credentials
        self.names = names
        self.transport = transport
    }

    deinit {
        // `stop()` ends the listener.
    }

    var port: UInt16 {
        transport.boundPort
    }

    var hop: ProxyHop {
        ProxyHop(
            kind: mode == .http ? .http : .socks5,
            host: "127.0.0.1",
            port: port,
            username: credentials?.user,
            password: credentials?.password
        )
    }

    /// A name the HTTPS test server's certificate carries, which a proxy maps to 127.0.0.1.
    ///
    /// A loopback destination never goes through Network.framework's proxy. Declared here, not on
    /// the server, because the server exists only on Apple platforms.
    static let proxiedName = "origin.test"

    /// Starts a proxy that requires `credentials` when given.
    static func start(
        _ mode: Mode,
        credentials: (user: String, password: String)? = nil,
        names: [String: String] = [proxiedName: "127.0.0.1"]
    ) async throws -> TestProxy {
        #if canImport(Darwin)
            let backbone = TransportBackbone.posixKqueue
        #else
            let backbone = TransportBackbone.posixEpoll
        #endif
        let transport = try TransportFactory.make(
            TransportConfiguration(
                host: "127.0.0.1",
                port: 0,
                backbone: backbone,
                eventLoopCount: 1
            )
        )
        let proxy = TestProxy(
            mode: mode,
            credentials: credentials,
            names: names,
            transport: transport
        )
        let connections = try await transport.start()
        Task {
            await withDiscardingTaskGroup { group in
                for await connection in connections {
                    group.addTask { await proxy.serve(connection) }
                }
            }
        }
        for _ in 0 ..< TestLivenessBudget.pollCount where transport.boundPort == 0 {
            try await Task.sleep(for: TestLivenessBudget.pollInterval)
        }
        return proxy
    }

    func stop() async {
        await transport.shutdown()
    }

    private func serve(_ client: any TransportConnection) async {
        var reader = Reader(connection: client)
        do {
            switch mode {
                case .http:
                    try await serveHTTP(client, reader: &reader)
                case .socks5:
                    try await serveSOCKS5(client, reader: &reader)
            }
        }
        catch {
            await client.close()
        }
    }

    // MARK: HTTP

    private func serveHTTP(_ client: any TransportConnection, reader: inout Reader) async throws {
        var lines: [Substring] = []
        var parts: [Substring] = []
        // A client may answer a 407 challenge on the same connection, as a real proxy allows.
        while true {
            let head = String(decoding: try await reader.readHead(), as: Unicode.UTF8.self)
            lines = head.split(separator: "\r\n", omittingEmptySubsequences: false)
            parts = (lines.first ?? "").split(separator: " ")
            guard parts.count == 3 else {
                await client.close()
                return
            }
            guard let credentials else {
                break
            }
            let expected =
                "Proxy-Authorization: Basic "
                + Self.base64(Array("\(credentials.user):\(credentials.password)".utf8))
            if lines.contains(where: {
                $0.caseInsensitiveHasPrefix(expected) && $0.count == expected.count
            }) {
                break
            }
            let challenge =
                "HTTP/1.1 407 Proxy Authentication Required\r\n"
                + "Proxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\n\r\n"
            try await client.send(Array(challenge.utf8))
        }
        if parts[0] == "CONNECT" {
            requests.withLock { $0.append("CONNECT \(parts[1])") }
            let (host, port) = Self.split(authority: String(parts[1]))
            let target = try await TCPClientConnector.connect(host: names[host] ?? host, port: port)
            try await client.send(Array("HTTP/1.1 200 Connection established\r\n\r\n".utf8))
            await Self.relay(client, target, leftover: reader.pending)
            return
        }
        requests.withLock { $0.append("\(parts[0]) \(parts[1])") }
        let body = Array("proxied:\(parts[0]) \(parts[1])".utf8)
        let reply = "HTTP/1.1 200 OK\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        try await client.send(Array(reply.utf8) + body)
        await client.close()
    }

    // MARK: SOCKS5

    private func serveSOCKS5(_ client: any TransportConnection, reader: inout Reader) async throws {
        let greeting = try await reader.read(2)
        let methods = try await reader.read(Int(greeting[1]))
        if let credentials {
            guard methods.contains(0x02) else {
                try await client.send([0x05, 0xFF])
                await client.close()
                return
            }
            try await client.send([0x05, 0x02])
            _ = try await reader.read(1)
            let user = try await reader.readLengthPrefixedText()
            let password = try await reader.readLengthPrefixedText()
            guard user == credentials.user, password == credentials.password else {
                try await client.send([0x01, 0x01])
                await client.close()
                return
            }
            try await client.send([0x01, 0x00])
        }
        else {
            try await client.send([0x05, 0x00])
        }
        let request = try await reader.read(4)
        let host: String
        switch request[3] {
            case 0x03:
                host = try await reader.readLengthPrefixedText()
            case 0x01:
                host = try await reader.read(4).map(String.init).joined(separator: ".")
            default:
                let bytes = try await reader.read(16)
                host = stride(from: 0, to: 16, by: 2)
                    .map { String(UInt16(bytes[$0]) << 8 | UInt16(bytes[$0 + 1]), radix: 16) }
                    .joined(separator: ":")
        }
        let portBytes = try await reader.read(2)
        let port = UInt16(portBytes[0]) << 8 | UInt16(portBytes[1])
        requests.withLock { $0.append("SOCKS5 \(host):\(port)") }
        let target = try await TCPClientConnector.connect(host: names[host] ?? host, port: port)
        try await client.send([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        await Self.relay(client, target, leftover: reader.pending)
    }

    // MARK: Plumbing

    private static func relay(
        _ client: any TransportConnection,
        _ target: any TransportConnection,
        leftover: [UInt8]
    ) async {
        if !leftover.isEmpty {
            try? await target.send(leftover)
        }
        await withTaskGroup(of: Void.self) { group in
            group.addTask { await pump(from: client, to: target) }
            group.addTask { await pump(from: target, to: client) }
            await group.next()
            group.cancelAll()
        }
        await client.close()
        await target.close()
    }

    private static func pump(
        from source: any TransportConnection, to sink: any TransportConnection
    ) async {
        while let bytes = try? await source.receive(maxLength: 64 * 1_024), !bytes.isEmpty {
            guard (try? await sink.send(bytes)) != nil else {
                return
            }
        }
    }

    static func split(authority: String) -> (String, UInt16) {
        if authority.hasPrefix("["), let close = authority.firstIndex(of: "]") {
            let host = String(authority[authority.index(after: authority.startIndex) ..< close])
            return (host, UInt16(authority[authority.index(close, offsetBy: 2)...]) ?? 0)
        }
        let colon = authority.lastIndex(of: ":") ?? authority.endIndex
        let port =
            colon < authority.endIndex ? UInt16(authority[authority.index(after: colon)...]) : nil
        return (String(authority[..<colon]), port ?? 0)
    }

    static func base64(_ bytes: [UInt8]) -> String {
        let letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        let alphabet = Array(letters.utf8)
        var output: [UInt8] = []
        var index = 0
        while index < bytes.count {
            let chunk = Array(bytes[index ..< min(index + 3, bytes.count)])
            let value = chunk.enumerated()
                .reduce(UInt32(0)) { $0 | UInt32($1.element) << (16 - 8 * UInt32($1.offset)) }
            for position in 0 ..< 4 {
                let sextet = Int(value >> (18 - 6 * UInt32(position)) & 0x3F)
                output.append(position <= chunk.count ? alphabet[sextet] : UInt8(ascii: "="))
            }
            index += 3
        }
        return String(decoding: output, as: Unicode.UTF8.self)
    }

    /// Exact reads off the client connection, keeping any excess for the tunnel.
    private struct Reader {
        let connection: any TransportConnection
        var pending: [UInt8] = []

        mutating func read(_ count: Int) async throws -> [UInt8] {
            while pending.count < count {
                guard let bytes = try await connection.receive(maxLength: 4_096), !bytes.isEmpty
                else {
                    throw TransportError.closed
                }
                pending += bytes
            }
            defer { pending.removeFirst(count) }
            return Array(pending.prefix(count))
        }

        /// A one-byte length, then that many bytes as text (SOCKS5 names and credentials).
        mutating func readLengthPrefixedText() async throws -> String {
            let length = Int(try await read(1)[0])
            return String(decoding: try await read(length), as: Unicode.UTF8.self)
        }

        mutating func readHead() async throws -> [UInt8] {
            let terminator: [UInt8] = [0x0D, 0x0A, 0x0D, 0x0A]
            while true {
                if let end = pending.indices.dropLast(3)
                    .first(where: { pending[$0 ..< $0 + 4].elementsEqual(terminator) })
                {
                    defer { pending.removeFirst(end + 4) }
                    return Array(pending.prefix(end))
                }
                guard let bytes = try await connection.receive(maxLength: 4_096), !bytes.isEmpty
                else {
                    throw TransportError.closed
                }
                pending += bytes
            }
        }
    }
}

extension Substring {
    func caseInsensitiveHasPrefix(_ prefix: String) -> Bool {
        lowercased().hasPrefix(prefix.lowercased())
    }
}
