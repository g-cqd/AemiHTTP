//
//  HTTPEndpointPolicy.swift
//  HTTPCore
//
//  Transport policy governing where HTTP credentials may travel and RFC 6890 non-globally-reachable
//  inward IP-literal classification (including IPv4-mapped, IPv4-compatible, NAT64, and site-local).
//  Foundation-free.
//

/// Transport policy governing where HTTP credentials may travel and RFC 6890 inward-address classification.
public enum HTTPEndpointPolicy {
    private static let loopbackHosts: Set<String> = ["localhost", "127.0.0.1", "::1", "[::1]"]

    /// Returns a human-readable refusal reason (never repeating the URL or host) when an endpoint is
    /// unsafe for `carriesCredential`, or `nil` when allowed.
    public static func refusal(scheme: String?, host: String?, carriesCredential: Bool) -> String? {
        guard let rawScheme = scheme, let rawHost = host, !rawHost.isEmpty else {
            return "it is not a URL"
        }
        let normalizedScheme = rawScheme.lowercased()
        let normalizedHost = rawHost.lowercased()
        switch normalizedScheme {
            case "https":
                return nil
            case "http" where !carriesCredential || loopbackHosts.contains(normalizedHost):
                return nil
            case "http":
                return
                    "plain http to another machine would send the credential unencrypted; "
                    + "use https, or http only for localhost"
            default:
                return "it is not an http or https URL"
        }
    }

    /// Returns `true` when `host` is an IPv4 or IPv6 literal (with optional `[…]` brackets and `%zone`)
    /// in a non-globally-reachable RFC 6890 range: loopback, private, link-local, site-local, CGNAT,
    /// documentation, multicast, unspecified, ULA, IPv4-mapped, IPv4-compatible, or NAT64 (`64:ff9b::/96`).
    ///
    /// Hostnames such as `"localhost"` or `"example.com"` return `false` (callers handle DNS names separately).
    public static func isInwardAddress(_ host: String) -> Bool {
        var trimmed = host.lowercased()
        if trimmed.hasPrefix("["), trimmed.hasSuffix("]") {
            trimmed = String(trimmed.dropFirst().dropLast())
        }
        if let pct = trimmed.firstIndex(of: "%") {
            trimmed = String(trimmed[..<pct])
        }
        if let v4 = parseIPv4(trimmed) {
            return isInwardIPv4(v4)
        }
        if let v6 = parseIPv6(trimmed) {
            return isInwardIPv6(v6)
        }
        return false
    }

    private static func isInwardIPv4(_ ip: UInt32) -> Bool {
        let a = (ip >> 24) & 0xFF
        let b = (ip >> 16) & 0xFF
        let c = (ip >> 8) & 0xFF
        if a == 0 || a == 10 || a == 127 || a >= 224 {
            return true
        }
        if a == 100, (64 ... 127).contains(b) {
            return true
        }
        if a == 169, b == 254 {
            return true
        }
        if a == 172, (16 ... 31).contains(b) {
            return true
        }
        if a == 192, b == 168 {
            return true
        }
        if a == 192, b == 0, c == 0 || c == 2 {
            return true
        }
        if a == 198, b == 18 || b == 19 {
            return true
        }
        if a == 198, b == 51, c == 100 {
            return true
        }
        if a == 203, b == 0, c == 113 {
            return true
        }
        return false
    }

    private static func isInwardIPv6(_ bytes: [UInt8]) -> Bool {
        let embeddedV4 =
            (UInt32(bytes[12]) << 24) | (UInt32(bytes[13]) << 16) | (UInt32(bytes[14]) << 8)
            | UInt32(bytes[15])
        // Unspecified ::, loopback ::1, and deprecated IPv4-compatible ::w.x.y.z
        if bytes[0 ..< 12].allSatisfy({ $0 == 0 }) {
            if embeddedV4 <= 1 {
                return true
            }
            return isInwardIPv4(embeddedV4)
        }
        // IPv4-mapped ::ffff:0:0/96
        if bytes[0 ..< 10].allSatisfy({ $0 == 0 }), bytes[10] == 0xFF, bytes[11] == 0xFF {
            return isInwardIPv4(embeddedV4)
        }
        // Well-known NAT64 prefix 64:ff9b::/96 (RFC 6052) and local-use 64:ff9b:1::/48 (RFC 8215)
        if bytes[0] == 0x00, bytes[1] == 0x64, bytes[2] == 0xFF, bytes[3] == 0x9B {
            if bytes[4 ..< 12].allSatisfy({ $0 == 0 }) {
                return isInwardIPv4(embeddedV4)
            }
            if bytes[4] == 0x00, bytes[5] == 0x01 {
                return true
            }
        }
        // Unique local fc00::/7
        if (bytes[0] & 0xFE) == 0xFC {
            return true
        }
        // Link-local fe80::/10 and deprecated site-local fec0::/10
        if bytes[0] == 0xFE, (bytes[1] & 0xC0) == 0x80 || (bytes[1] & 0xC0) == 0xC0 {
            return true
        }
        // Multicast ff00::/8
        if bytes[0] == 0xFF {
            return true
        }
        // Documentation 2001:db8::/32
        if bytes[0] == 0x20, bytes[1] == 0x01, bytes[2] == 0x0D, bytes[3] == 0xB8 {
            return true
        }
        // Discard 100::/64
        if bytes[0] == 0x01, bytes[1] == 0x00, bytes[2 ..< 8].allSatisfy({ $0 == 0 }) {
            return true
        }
        return false
    }

    /// Strict dotted-quad decimal parser (rejects leading zeros / octal / hex smuggling).
    private static func parseIPv4(_ s: String) -> UInt32? {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else {
            return nil
        }
        var result: UInt32 = 0
        for part in parts {
            guard !part.isEmpty, part.count <= 3 else {
                return nil
            }
            if part.count > 1, part.first == "0" {
                return nil
            }
            var val: UInt32 = 0
            for ch in part.utf8 {
                guard ch >= 0x30, ch <= 0x39 else {
                    return nil
                }
                val = val * 10 + UInt32(ch - 0x30)
            }
            guard val <= 255 else {
                return nil
            }
            result = (result << 8) | val
        }
        return result
    }

    private static func parseIPv6(_ s: String) -> [UInt8]? {
        guard s.contains(":") else {
            return nil
        }
        let halves = s.split(separator: "::", maxSplits: 2, omittingEmptySubsequences: false)
        guard halves.count <= 2 else {
            return nil
        }
        guard let left = parseIPv6Groups(halves[0]) else {
            return nil
        }
        let full: [UInt16]
        if halves.count == 2 {
            guard let right = parseIPv6Groups(halves[1]) else {
                return nil
            }
            let missing = 8 - left.count - right.count
            guard missing >= 1 else {
                return nil
            }
            full = left + Array(repeating: UInt16(0), count: missing) + right
        }
        else {
            guard left.count == 8 else {
                return nil
            }
            full = left
        }
        var out: [UInt8] = []
        out.reserveCapacity(16)
        for g in full {
            out.append(UInt8((g >> 8) & 0xFF))
            out.append(UInt8(g & 0xFF))
        }
        return out
    }

    private static func parseIPv6Groups(_ sub: Substring) -> [UInt16]? {
        guard !sub.isEmpty else {
            return []
        }
        let items = sub.split(separator: ":", omittingEmptySubsequences: false)
        var groups: [UInt16] = []
        for (idx, item) in items.enumerated() {
            if idx == items.count - 1, item.contains(".") {
                guard let v4 = parseIPv4(String(item)) else {
                    return nil
                }
                groups.append(UInt16((v4 >> 16) & 0xFFFF))
                groups.append(UInt16(v4 & 0xFFFF))
                continue
            }
            guard !item.isEmpty, item.count <= 4, let val = UInt16(item, radix: 16) else {
                return nil
            }
            groups.append(val)
        }
        return groups
    }
}
