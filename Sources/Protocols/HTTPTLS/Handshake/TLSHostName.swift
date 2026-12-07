//
//  TLSHostName.swift
//  HTTPTLS
//
//  One answer to "is this host an IP address?", shared by the two places that must agree on it:
//  SNI, which may not carry an IP literal (RFC 6066 §3), and the server's identity, which an IP
//  literal matches against `iPAddress` SANs rather than DNS names (RFC 6125 §1.7.2, RFC 5280
//  §4.2.1.6).
//

/// Host-name classification for SNI and server identity, and for the client's proxy bypass list.
package enum TLSHostName {
    /// `host` without the brackets an IPv6 literal carries in a URL authority (RFC 3986 §3.2.2).
    package static func unbracketed(_ host: String) -> String {
        guard host.hasPrefix("["), host.hasSuffix("]"), host.count >= 2 else {
            return host
        }
        return String(host.dropFirst().dropLast())
    }

    /// Whether `host` is an IPv4 dotted quad or an IPv6 literal rather than a DNS name.
    package static func isIPAddressLiteral(_ host: String) -> Bool {
        let bare = unbracketed(host)
        if bare.contains(":") {
            return true
        }
        let parts = bare.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { !$0.isEmpty && $0.allSatisfy(\.isNumber) }
    }
}
