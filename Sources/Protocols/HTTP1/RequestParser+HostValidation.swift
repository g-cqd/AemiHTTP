//
//  RequestParser+HostValidation.swift
//  HTTP1
//
//  RFC 9110 §7.2 / RFC 3986 §3.2.2 — strict syntactic validation of the HTTP/1.1 `Host` header
//  (`uri-host [ ":" port ]`), operating directly on borrowed `String.UTF8View` slices with zero
//  heap allocations (eliminating `Array(value.utf8)` and `lowercased()` copies on every request).
//

extension RequestParser {
    /// Validates an HTTP/1.1 `Host = uri-host [ ":" port ]` value (RFC 9110 §7.2 / RFC 3986 §3.2.2).
    ///
    /// Rejects whitespace, `@`, `/`, `?`, `#`, `\`, and non-numeric or `> 65535` ports.
    /// Empty `Host:` is permitted by RFC 9110 §7.2 when the target has no host.
    static func isValidHostValue(_ value: String) -> Bool {
        let utf8 = value.utf8
        guard let first = utf8.first else {
            return true
        }
        let portRange: Range<String.UTF8View.Index>?
        if first == UInt8(ascii: "[") {
            guard let parsed = parseBracketedIPv6Host(utf8) else {
                return false
            }
            portRange = parsed
        }
        else {
            guard let parsed = parseRegNameHost(utf8) else {
                return false
            }
            portRange = parsed
        }
        return isValidOptionalPort(utf8, range: portRange)
    }

    /// Validates `absolute-form` target authority against `Host` (RFC 9112 §3.2.2).
    ///
    /// Origin-form (`/path`), asterisk-form (`*`), and authority-form (`host:port` for CONNECT)
    /// short-circuit on the very first byte (`/` or `*`) with zero allocations.
    static func absoluteTargetMatchesHost(target: String, host: String) -> Bool {
        let utf8 = target.utf8
        guard let first = utf8.first else {
            return true
        }
        // Fast path: 99.9% of HTTP/1.1 targets are origin-form ("/...") or asterisk ("*").
        // Only "http://" / "https://" can start with 'h' or 'H'.
        if first != UInt8(ascii: "h"), first != UInt8(ascii: "H") {
            return true
        }
        guard let authorityStart = stripHTTPSchemePrefix(utf8) else {
            return true
        }
        var authorityEnd = authorityStart
        while authorityEnd < utf8.endIndex {
            let byte = utf8[authorityEnd]
            if byte == UInt8(ascii: "/") || byte == UInt8(ascii: "?") || byte == UInt8(ascii: "#") {
                break
            }
            if byte == UInt8(ascii: "@") {
                // Reject userinfo in absolute-form HTTP URIs (RFC 9110 §4.2.4).
                return false
            }
            authorityEnd = utf8.index(after: authorityEnd)
        }
        guard authorityEnd > authorityStart else {
            return false
        }
        return asciiCaseInsensitiveEqual(utf8[authorityStart ..< authorityEnd], host.utf8)
    }

    /// Strips case-insensitive `http://` or `https://` prefix, returning the index of the authority.
    private static func stripHTTPSchemePrefix(
        _ utf8: String.UTF8View
    ) -> String.UTF8View.Index? {
        var idx = utf8.startIndex
        func consumeASCII(_ lower: UInt8) -> Bool {
            guard idx < utf8.endIndex else {
                return false
            }
            let byte = utf8[idx]
            let lowered = (byte >= 0x41 && byte <= 0x5A) ? byte &+ 0x20 : byte
            guard lowered == lower else {
                return false
            }
            idx = utf8.index(after: idx)
            return true
        }
        guard consumeASCII(UInt8(ascii: "h")),
            consumeASCII(UInt8(ascii: "t")),
            consumeASCII(UInt8(ascii: "t")),
            consumeASCII(UInt8(ascii: "p"))
        else {
            return nil
        }
        // Optional 's' / 'S'
        if idx < utf8.endIndex {
            let byte = utf8[idx]
            if byte == UInt8(ascii: "s") || byte == UInt8(ascii: "S") {
                idx = utf8.index(after: idx)
            }
        }
        guard consumeASCII(UInt8(ascii: ":")),
            consumeASCII(UInt8(ascii: "/")),
            consumeASCII(UInt8(ascii: "/"))
        else {
            return nil
        }
        return idx
    }

    private static func asciiCaseInsensitiveEqual(
        _ lhs: Substring.UTF8View,
        _ rhs: String.UTF8View
    ) -> Bool {
        var i = lhs.startIndex
        var j = rhs.startIndex
        while i < lhs.endIndex, j < rhs.endIndex {
            let a = lhs[i]
            let b = rhs[j]
            let la = (a >= 0x41 && a <= 0x5A) ? a &+ 0x20 : a
            let lb = (b >= 0x41 && b <= 0x5A) ? b &+ 0x20 : b
            if la != lb {
                return false
            }
            i = lhs.index(after: i)
            j = rhs.index(after: j)
        }
        return i == lhs.endIndex && j == rhs.endIndex
    }

    private static func parseBracketedIPv6Host(
        _ utf8: String.UTF8View
    ) -> Range<String.UTF8View.Index>?? {
        let start = utf8.index(after: utf8.startIndex)
        var close = start
        while close < utf8.endIndex, utf8[close] != UInt8(ascii: "]") {
            guard isIPv6LiteralByte(utf8[close]) else {
                return nil
            }
            close = utf8.index(after: close)
        }
        guard close < utf8.endIndex, close > start else {
            return nil
        }
        let afterClose = utf8.index(after: close)
        if afterClose == utf8.endIndex {
            return .some(nil)
        }
        guard utf8[afterClose] == UInt8(ascii: ":") else {
            return nil
        }
        let portStart = utf8.index(after: afterClose)
        return .some(portStart ..< utf8.endIndex)
    }

    private static func parseRegNameHost(
        _ utf8: String.UTF8View
    ) -> Range<String.UTF8View.Index>?? {
        var idx = utf8.startIndex
        var colon: String.UTF8View.Index?
        while idx < utf8.endIndex {
            let byte = utf8[idx]
            if byte == UInt8(ascii: ":") {
                colon = idx
                break
            }
            guard isRegNameByte(byte) else {
                return nil
            }
            if byte == UInt8(ascii: "%") {
                // RFC 3986 §2.1: a percent sign starts a pct-encoded octet, `%` HEXDIG HEXDIG.
                let first = utf8.index(after: idx)
                guard first < utf8.endIndex,
                    let second = utf8.index(first, offsetBy: 1, limitedBy: utf8.endIndex),
                    second < utf8.endIndex, isHexDigit(utf8[first]), isHexDigit(utf8[second])
                else {
                    return nil
                }
            }
            idx = utf8.index(after: idx)
        }
        guard idx > utf8.startIndex else {
            return nil
        }
        guard let colon else {
            return .some(nil)
        }
        let portStart = utf8.index(after: colon)
        var scan = portStart
        while scan < utf8.endIndex {
            if utf8[scan] == UInt8(ascii: ":") {
                return nil
            }
            scan = utf8.index(after: scan)
        }
        return .some(portStart ..< utf8.endIndex)
    }

    private static func isValidOptionalPort(
        _ utf8: String.UTF8View,
        range: Range<String.UTF8View.Index>?
    ) -> Bool {
        guard let range else {
            return true
        }
        guard range.lowerBound < range.upperBound else {
            return false
        }
        var digits = 0
        var value = 0
        var idx = range.lowerBound
        while idx < range.upperBound {
            digits &+= 1
            guard digits <= 5 else {
                return false
            }
            let byte = utf8[idx]
            guard byte >= 0x30, byte <= 0x39 else {
                return false
            }
            value = value &* 10 &+ Int(byte &- 0x30)
            idx = utf8.index(after: idx)
        }
        return value <= 65_535
    }

    private static func isIPv6LiteralByte(_ byte: UInt8) -> Bool {
        (byte >= 0x30 && byte <= 0x39)
            || (byte >= 0x41 && byte <= 0x46)
            || (byte >= 0x61 && byte <= 0x66)
            || byte == UInt8(ascii: ":")
            || byte == UInt8(ascii: ".")
    }

    private static func isHexDigit(_ byte: UInt8) -> Bool {
        (byte >= 0x30 && byte <= 0x39) || (byte >= 0x41 && byte <= 0x46)
            || (byte >= 0x61 && byte <= 0x66)
    }

    private static func isRegNameByte(_ byte: UInt8) -> Bool {
        if (byte >= 0x30 && byte <= 0x39)
            || (byte >= 0x41 && byte <= 0x5A)
            || (byte >= 0x61 && byte <= 0x7A)
        {
            return true
        }
        switch byte {
            case UInt8(ascii: "-"), UInt8(ascii: "."), UInt8(ascii: "_"), UInt8(ascii: "~"),
                UInt8(ascii: "%"), UInt8(ascii: "!"), UInt8(ascii: "$"), UInt8(ascii: "&"),
                UInt8(ascii: "'"), UInt8(ascii: "("), UInt8(ascii: ")"), UInt8(ascii: "*"),
                UInt8(ascii: "+"), UInt8(ascii: ","), UInt8(ascii: ";"), UInt8(ascii: "="):
                return true
            default:
                return false
        }
    }
}
