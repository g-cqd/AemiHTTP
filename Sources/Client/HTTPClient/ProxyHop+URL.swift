//
//  ProxyHop+URL.swift
//  HTTPClient
//
//  A proxy written as curl and the `*_proxy` variables write it.
//

public import HTTPTransport

extension ProxyHop {
    /// Parses `[scheme://][user[:password]@]host[:port][/]` as curl does.
    ///
    /// `http://` (or no scheme) is an HTTP proxy; `socks5://` and `socks5h://` are SOCKS5. A
    /// missing port is 1080, curl's default. Returns `nil` for anything else, including `https://`:
    /// TLS to the proxy itself is not supported.
    public init?(proxyURL text: String) {
        var rest = text.trimmingASCIIWhitespace()
        var kind = Kind.http
        if let colon = rest.firstIndex(of: ":"), rest[colon...].hasPrefix("://") {
            switch rest[..<colon].lowercased() {
                case "http":
                    kind = .http
                case "socks5", "socks5h":
                    kind = .socks5
                default:
                    return nil
            }
            rest = rest[rest.index(colon, offsetBy: 3)...]
        }
        if let slash = rest.firstIndex(of: "/") {
            rest = rest[..<slash]
        }
        var username: String?
        var password: String?
        if let at = rest.lastIndex(of: "@") {
            let userinfo = rest[..<at]
            rest = rest[rest.index(after: at)...]
            if let colon = userinfo.firstIndex(of: ":") {
                username = Self.percentDecoded(userinfo[..<colon])
                password = Self.percentDecoded(userinfo[userinfo.index(after: colon)...])
            }
            else {
                username = Self.percentDecoded(userinfo)
            }
        }
        guard let (host, port) = Self.hostAndPort(rest), !host.isEmpty else {
            return nil
        }
        self.init(kind: kind, host: host, port: port, username: username, password: password)
    }

    private static func hostAndPort(_ authority: Substring) -> (String, UInt16)? {
        if authority.hasPrefix("[") {
            guard let close = authority.firstIndex(of: "]") else {
                return nil
            }
            let host = String(authority[authority.index(after: authority.startIndex) ..< close])
            let tail = authority[authority.index(after: close)...]
            guard !tail.isEmpty else {
                return (host, 1_080)
            }
            guard tail.hasPrefix(":"), let port = UInt16(tail.dropFirst()), port > 0 else {
                return nil
            }
            return (host, port)
        }
        guard let colon = authority.lastIndex(of: ":") else {
            return (String(authority), 1_080)
        }
        guard let port = UInt16(authority[authority.index(after: colon)...]), port > 0 else {
            return nil
        }
        return (String(authority[..<colon]), port)
    }

    /// `%XX` sequences decoded (RFC 3986 §2.1); a malformed one is kept as written.
    private static func percentDecoded(_ text: Substring) -> String {
        var bytes: [UInt8] = []
        var index = text.utf8.startIndex
        let utf8 = text.utf8
        while index < utf8.endIndex {
            let byte = utf8[index]
            if byte == UInt8(ascii: "%"),
                let high = utf8.index(index, offsetBy: 1, limitedBy: utf8.endIndex),
                let low = utf8.index(index, offsetBy: 2, limitedBy: utf8.endIndex),
                low < utf8.endIndex,
                let value = UInt8(
                    String(decoding: [utf8[high], utf8[low]], as: Unicode.UTF8.self),
                    radix: 16
                )
            {
                bytes.append(value)
                index = utf8.index(after: low)
                continue
            }
            bytes.append(byte)
            index = utf8.index(after: index)
        }
        return String(decoding: bytes, as: Unicode.UTF8.self)
    }
}

extension StringProtocol {
    /// The text without leading and trailing ASCII spaces and tabs.
    func trimmingASCIIWhitespace() -> Substring {
        var view = self[...]
        while let first = view.first, first == " " || first == "\t" { view = view.dropFirst() }
        while let last = view.last, last == " " || last == "\t" { view = view.dropLast() }
        return Substring(view)
    }
}
