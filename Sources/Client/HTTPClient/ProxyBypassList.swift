//
//  ProxyBypassList.swift
//  HTTPClient
//
//  The hosts that skip the proxy, in the syntax of curl's `no_proxy`: `*` for every host, a host
//  name that also covers its subdomains (a leading `.` or `*.` changes nothing), an IP literal, or a
//  CIDR prefix. Names compare without case; a `:port` suffix is ignored, as curl does.
//

internal import HTTPTLS
internal import HTTPTransport

/// Hosts that go direct rather than through the proxy.
struct ProxyBypassList: Sendable {
    private var matchesEverything = false
    private var names: [String] = []
    private var prefixes: [IPPrefix] = []

    /// The entries of a comma-separated list such as `no_proxy`.
    init(list: String) {
        self.init(list.split(separator: ",").map(String.init))
    }

    init(_ entries: [String]) {
        for raw in entries {
            var entry = raw.trimmingASCIIWhitespace().lowercased()
            guard !entry.isEmpty else {
                continue
            }
            if entry == "*" {
                matchesEverything = true
                continue
            }
            if let prefix = IPPrefix(entry) {
                prefixes.append(prefix)
                continue
            }
            if let address = IPAddress(TLSHostName.unbracketed(entry)) {
                prefixes.append(IPPrefix(address: address, bits: address.bitWidth))
                continue
            }
            if entry.hasPrefix("*.") {
                entry.removeFirst(2)
            }
            while entry.hasPrefix(".") {
                entry.removeFirst()
            }
            if let colon = entry.lastIndex(of: ":") {
                entry = String(entry[..<colon])
            }
            if !entry.isEmpty {
                names.append(entry)
            }
        }
    }

    /// Whether `host` (a name or an IP literal) skips the proxy.
    func excludes(host: String) -> Bool {
        if matchesEverything {
            return true
        }
        let candidate = TLSHostName.unbracketed(host.lowercased())
        if let address = IPAddress(candidate) {
            return prefixes.contains { $0.contains(address) }
        }
        return names.contains { candidate == $0 || candidate.hasSuffix("." + $0) }
    }
}
