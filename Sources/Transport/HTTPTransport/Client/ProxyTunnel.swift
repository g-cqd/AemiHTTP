//
//  ProxyTunnel.swift
//  HTTPTransport
//
//  The handshakes that turn a connection to a proxy into a tunnel to the target: HTTP `CONNECT`
//  (RFC 9110 §9.3.6, Basic credentials per RFC 7617) and SOCKS5 `CONNECT` (RFC 1928, username and
//  password per RFC 1929). Each reads only what its reply holds, so the tunnel's first byte is the
//  target's.
//

internal import HTTPCore

/// Proxy tunnel handshakes over an already-connected ``TransportConnection``.
public enum ProxyTunnel {
    /// The target as the proxy is asked to reach it.
    public enum Target: Sendable, Equatable {
        /// A host name the proxy resolves.
        case name(String, port: UInt16)
        /// An address the client resolved (and vetted) itself.
        case address(IPAddress, port: UInt16)
    }

    /// The largest `CONNECT` reply head read before the proxy is refused.
    static let maxReplyHead = 16 * 1_024

    /// Asks `hop` over `connection` for a tunnel to `target`; throws when the proxy refuses.
    public static func establish(
        _ hop: ProxyHop,
        to target: Target,
        over connection: any TransportConnection
    ) async throws {
        var reader = ExactReader(connection: connection)
        switch hop.kind {
            case .http:
                try await connection.send(connectRequest(to: target, credentials: credentials(hop)))
                try await readConnectReply(&reader)
            case .socks5:
                try await socks5(hop, to: target, over: connection, reader: &reader)
        }
        guard reader.pending.isEmpty else {
            throw TransportError.ioFailed("proxy sent bytes past its reply")
        }
    }

    private static func credentials(_ hop: ProxyHop) -> (String, String)? {
        guard let user = hop.username else {
            return nil
        }
        return (user, hop.password ?? "")
    }

    // MARK: - HTTP CONNECT

    /// The `CONNECT` request for `target` (RFC 9110 §9.3.6: authority-form, `Host` the same).
    static func connectRequest(to target: Target, credentials: (String, String)?) -> [UInt8] {
        let authority = Self.authority(target)
        var head = "CONNECT \(authority) HTTP/1.1\r\nHost: \(authority)\r\n"
        if let (user, password) = credentials {
            let token = Base64.encode(
                Array("\(user):\(password)".utf8),
                alphabet: .standard,
                padded: true
            )
            head += "Proxy-Authorization: Basic \(token)\r\n"
        }
        return Array((head + "\r\n").utf8)
    }

    static func authority(_ target: Target) -> String {
        switch target {
            case .name(let host, let port):
                return host.contains(":") && !host.hasPrefix("[")
                    ? "[\(host)]:\(port)" : "\(host):\(port)"
            case .address(let address, let port):
                if case .v6 = address {
                    return "[\(address.canonicalText)]:\(port)"
                }
                return "\(address.canonicalText):\(port)"
        }
    }

    /// Reads the reply head and accepts any 2xx (RFC 9110 §9.3.6).
    private static func readConnectReply(_ reader: inout ExactReader) async throws {
        let head = try await reader.readThroughBlankLine(limit: maxReplyHead)
        let statusLine = String(decoding: head.prefix { $0 != 0x0D }, as: Unicode.UTF8.self)
        let parts = statusLine.split(separator: " ", maxSplits: 2)
        guard parts.count >= 2, parts[0].hasPrefix("HTTP/1."), let code = Int(parts[1]) else {
            throw TransportError.ioFailed("proxy sent no HTTP reply to CONNECT")
        }
        guard (200 ..< 300).contains(code) else {
            throw TransportError.ioFailed("proxy refused CONNECT: \(statusLine)")
        }
    }

    // MARK: - SOCKS5

    private static func socks5(
        _ hop: ProxyHop,
        to target: Target,
        over connection: any TransportConnection,
        reader: inout ExactReader
    ) async throws {
        let credentials = credentials(hop)
        // Greeting: version 5, the methods offered (RFC 1928 §3).
        let methods: [UInt8] = credentials == nil ? [0x00] : [0x00, 0x02]
        try await connection.send([0x05, UInt8(methods.count)] + methods)
        let choice = try await reader.read(2)
        guard choice[0] == 0x05 else {
            throw TransportError.ioFailed("proxy is not SOCKS5")
        }
        switch choice[1] {
            case 0x00:
                break
            case 0x02:
                guard let (user, password) = credentials else {
                    throw TransportError.ioFailed("SOCKS5 proxy asks for credentials")
                }
                try await connection.send(try userPasswordRequest(user, password))
                let status = try await reader.read(2)
                guard status[1] == 0x00 else {
                    throw TransportError.ioFailed("SOCKS5 proxy refused the credentials")
                }
            default:
                throw TransportError.ioFailed("SOCKS5 proxy accepts no offered method")
        }
        try await connection.send(try socks5ConnectRequest(to: target))
        try await readSOCKS5Reply(&reader)
    }

    /// The RFC 1929 username/password request.
    static func userPasswordRequest(_ user: String, _ password: String) throws -> [UInt8] {
        let name = Array(user.utf8)
        let secret = Array(password.utf8)
        guard name.count <= 255, secret.count <= 255 else {
            throw TransportError.ioFailed("SOCKS5 credentials are longer than 255 bytes")
        }
        return [0x01, UInt8(name.count)] + name + [UInt8(secret.count)] + secret
    }

    /// The RFC 1928 §4 `CONNECT` request for `target`.
    static func socks5ConnectRequest(to target: Target) throws -> [UInt8] {
        var request: [UInt8] = [0x05, 0x01, 0x00]
        let port: UInt16
        switch target {
            case .name(let host, let targetPort):
                let name = Array(host.utf8)
                guard !name.isEmpty, name.count <= 255 else {
                    throw TransportError.ioFailed("SOCKS5 host name must be 1 to 255 bytes")
                }
                request += [0x03, UInt8(name.count)] + name
                port = targetPort
            case .address(let address, let targetPort):
                switch address {
                    case .v4(let value):
                        request += [0x01] + bigEndianBytes(UInt64(value), count: 4)
                    case .v6(let high, let low):
                        request +=
                            [0x04] + bigEndianBytes(high, count: 8) + bigEndianBytes(low, count: 8)
                }
                port = targetPort
        }
        return request + [UInt8(port >> 8), UInt8(port & 0xFF)]
    }

    /// The low `count` bytes of `value`, most significant first (network byte order).
    private static func bigEndianBytes(_ value: UInt64, count: Int) -> [UInt8] {
        (0 ..< count).reversed().map { UInt8(truncatingIfNeeded: value >> (8 * UInt64($0))) }
    }

    /// Reads the RFC 1928 §6 reply, whose bound address has the length its type says.
    private static func readSOCKS5Reply(_ reader: inout ExactReader) async throws {
        let head = try await reader.read(4)
        guard head[0] == 0x05 else {
            throw TransportError.ioFailed("proxy is not SOCKS5")
        }
        guard head[1] == 0x00 else {
            throw TransportError.ioFailed("SOCKS5 proxy refused CONNECT: \(socks5Reason(head[1]))")
        }
        let addressLength: Int
        switch head[3] {
            case 0x01:
                addressLength = 4
            case 0x04:
                addressLength = 16
            case 0x03:
                addressLength = Int(try await reader.read(1)[0])
            default:
                throw TransportError.ioFailed("SOCKS5 reply has an unknown address type")
        }
        _ = try await reader.read(addressLength + 2)
    }

    static func socks5Reason(_ code: UInt8) -> String {
        let reasons = [
            "general failure",
            "not allowed by ruleset",
            "network unreachable",
            "host unreachable",
            "connection refused",
            "TTL expired",
            "command not supported",
            "address type not supported"
        ]
        guard (1 ... reasons.count).contains(Int(code)) else {
            return "error \(code)"
        }
        return reasons[Int(code) - 1]
    }
}
