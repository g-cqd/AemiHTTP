//
//  AltSvcCache.swift
//  HTTPClient
//
//  RFC 7838 `Alt-Svc` discovery cache and per-origin HTTP/3 negative cache (for networks that block
//  UDP/443). Pure Foundation-free value logic, thread-safe inside ``HTTPConnectionPool``.
//

/// A discovered HTTP/3 alternative service endpoint (RFC 7838).
struct AltSvcCache: Sendable {
    static let maxEntries = 1_024
    private var entries: [HTTPOrigin: AltSvcEntry] = [:]
    private var negativeUntil: [HTTPOrigin: ContinuousClock.Instant] = [:]

    /// Records any `h3` advertisement from an `Alt-Svc` header (RFC 7838 §3).
    ///
    /// Only alternatives on the origin's own host are kept: one naming another host would be
    /// dialed and verified as that host, so whoever sets the header would choose the server
    /// (RFC 7838 §2.1 requires the alternative to be authoritative for the origin). RFC 7838 lets
    /// a client ignore any alternative.
    mutating func observe(
        headerValue: String,
        for origin: HTTPOrigin,
        now: ContinuousClock.Instant = .now
    ) {
        let trimmed = Self.trimASCIIWhitespace(headerValue[...])
        if trimmed.lowercased() == "clear" {
            entries.removeValue(forKey: origin)
            return
        }
        for part in trimmed.split(separator: ",") {
            let segments = part.split(separator: ";").map { Self.trimASCIIWhitespace($0) }
            guard let first = segments.first,
                let eq = first.firstIndex(of: "=")
            else { continue }
            let proto = Self.trimASCIIWhitespace(first[..<eq])
            guard proto == "h3" else { continue }
            var authority = String(Self.trimASCIIWhitespace(first[first.index(after: eq)...]))
            if authority.hasPrefix("\""), authority.hasSuffix("\""), authority.count >= 2 {
                authority = String(authority.dropFirst().dropLast())
            }
            guard let colon = authority.lastIndex(of: ":"),
                let port = UInt16(authority[authority.index(after: colon)...]),
                port > 0
            else { continue }
            let hostPart = String(authority[..<colon])
            guard hostPart.isEmpty || hostPart.lowercased() == origin.host.lowercased() else {
                continue
            }
            var maxAgeSeconds = 86_400  // RFC 7838 §3.1 default 24h
            for param in segments.dropFirst() {
                let lower = param.lowercased()
                if lower.hasPrefix("ma="), let seconds = Int(lower.dropFirst(3)), seconds >= 0 {
                    maxAgeSeconds = min(seconds, 30 * 86_400)
                }
            }
            if maxAgeSeconds == 0 {
                entries.removeValue(forKey: origin)
            }
            else {
                if entries[origin] == nil, entries.count >= Self.maxEntries {
                    entries = entries.filter { now < $0.value.expiresAt }
                    if entries.count >= Self.maxEntries,
                        let oldest = entries.min(by: { $0.value.expiresAt < $1.value.expiresAt })?
                            .key
                    {
                        entries.removeValue(forKey: oldest)
                    }
                }
                entries[origin] = AltSvcEntry(
                    host: origin.host,
                    port: port,
                    expiresAt: now.advanced(by: .seconds(maxAgeSeconds))
                )
            }
            return
        }
    }

    /// Returns a live HTTP/3 alternative endpoint for `origin`, unless currently negatively cached.
    mutating func endpoint(
        for origin: HTTPOrigin, now: ContinuousClock.Instant = .now
    ) -> AltSvcEntry? {
        if let blocked = negativeUntil[origin] {
            if now < blocked {
                return nil
            }
            negativeUntil.removeValue(forKey: origin)
        }
        guard let entry = entries[origin] else {
            return nil
        }
        if now >= entry.expiresAt {
            entries.removeValue(forKey: origin)
            return nil
        }
        return entry
    }

    /// Marks `origin` as unable to complete QUIC/UDP handshakes for `cooldown` (default 5 minutes).
    mutating func recordQUICFailure(
        for origin: HTTPOrigin,
        cooldown: Duration = .seconds(300),
        now: ContinuousClock.Instant = .now
    ) {
        if negativeUntil[origin] == nil, negativeUntil.count >= Self.maxEntries {
            negativeUntil = negativeUntil.filter { now < $0.value }
            if negativeUntil.count >= Self.maxEntries,
                let oldest = negativeUntil.min(by: { $0.value < $1.value })?.key
            {
                negativeUntil.removeValue(forKey: oldest)
            }
        }
        negativeUntil[origin] = now.advanced(by: cooldown)
    }

    private static func trimASCIIWhitespace(_ s: Substring) -> Substring {
        var view = s
        while let first = view.first, first == " " || first == "\t" { view = view.dropFirst() }
        while let last = view.last, last == " " || last == "\t" { view = view.dropLast() }
        return view
    }
}
