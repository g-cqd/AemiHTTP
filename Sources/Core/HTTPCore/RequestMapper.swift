//
//  RequestMapper.swift
//  HTTPCore
//
//  RFC 9113 §8.3 / RFC 9114 §4.3 — turning a decoded header-field list (HPACK for HTTP/2, QPACK for
//  HTTP/3) into an ``HTTPRequest``. The two protocols share these rules verbatim: the request
//  pseudo-headers (:method, :scheme, :authority, :path) carry the control data and MUST precede the
//  regular fields, each appear at most once, and be drawn only from that set; field names MUST be
//  lowercase (§8.2.1 / §4.2); connection-specific fields are forbidden (§8.2.2 / §4.2); and a scheme
//  with a mandatory authority component (http/https) requires a non-empty :authority or Host
//  (§8.3.1 / §4.3.1). The only per-protocol difference is the error a violation maps to, so the
//  engine passes a `malformed` factory and this stays the single source of truth for both.
//  Iterative; no recursion.
//

/// Maps a decoded header-field list onto an ``HTTPRequest`` (RFC 9113 §8.3 / RFC 9114 §4.3), shared by
/// the HTTP/2 and HTTP/3 engines so the §8.2/§4.2 validation lives in exactly one place.
public enum RequestMapper {
    /// Connection-specific fields forbidden in an HTTP/2 or HTTP/3 request (RFC 9113 §8.2.2 / 9114 §4.2).
    private static let forbiddenFields: Set<String> = [
        "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade"
    ]

    /// Builds an ``HTTPRequest`` from `fields`, validating the shared §8.3/§4.3 + §8.2/§4.2 rules, and
    /// surfaces an Extended CONNECT `:protocol` (RFC 8441 / RFC 9220) when present.
    ///
    /// A violation throws `malformed(reason)`: the caller bakes in the stream scope and the protocol's
    /// own malformed-request code (HTTP/2 PROTOCOL_ERROR / HTTP/3 H3_MESSAGE_ERROR), so this logic is
    /// identical for both engines.
    public static func makeRequest<E: Error>(
        from fields: [HeaderField],
        malformed: (String) -> E
    ) throws(E) -> (request: HTTPRequest, connectProtocol: String?) {
        var method: String?
        var scheme: String?
        var authority: String?
        var path: String?
        var connectProtocol: String?
        var headerFields = HTTPFields()
        var hostValue: String?
        var sawRegularField = false

        // `fields` arrives already bounded: the HPACK/QPACK decoder enforces `maxFieldCount`,
        // `maxHeaderListSize`, and `maxFieldSize` at decode time (the single chokepoint), so the
        // field-count / header-list exhaustion vectors are stopped upstream and not re-checked here.
        //
        // Indexed `while`, NOT `for field in fields`: `for-in` goes through `IndexingIterator.next()`,
        // which costs ~2 heap allocations per element in an unoptimized build — every `swift test` run.
        // Release specializes it away, so this is not a production cost; it is a *measurement* cost, and
        // it is the reason to care here specifically. `RequestMapperAllocationTests` pins this routine's
        // allocation floor, and as a `for-in` ~14 of that pinned 17 was iterator traffic rather than the
        // owned request — the oracle was mostly measuring itself and would not have caught a doubling of
        // the real cost. Do not "tidy" this back into a `for-in`.
        var index = 0
        while index < fields.count {
            let field = fields[index]
            index += 1
            if field.name.hasPrefix(":") {
                guard !sawRegularField else {
                    throw malformed("pseudo-header after a regular field")
                }
                try assignPseudo(
                    field,
                    method: &method,
                    scheme: &scheme,
                    authority: &authority,
                    path: &path,
                    connectProtocol: &connectProtocol,
                    malformed: malformed
                )
            }
            else {
                sawRegularField = true
                if field.name == "host" {
                    guard hostValue == nil else {
                        throw malformed("duplicate Host header")
                    }
                    hostValue = field.value
                }
                try appendRegular(field, to: &headerFields, malformed: malformed)
            }
        }

        guard let method else {
            throw malformed("missing :method")
        }
        guard let parsedMethod = HTTPMethod(rawValue: method) else {
            throw malformed("invalid :method token")
        }

        // CONNECT has two shapes. Standard CONNECT (RFC 9113 §8.5 / RFC 9114 §4.4) carries ONLY
        // :authority and MUST omit :scheme and :path — the target is the tunnel authority. Extended
        // CONNECT (RFC 8441 §4 / RFC 9220, :protocol present) is a normal request carrying :scheme/:path.
        if parsedMethod == .connect, connectProtocol == nil {
            guard authority != nil else {
                throw malformed("CONNECT requires :authority")
            }
            guard scheme == nil, path == nil else {
                throw malformed("CONNECT must omit :scheme and :path")
            }
        }
        else {
            guard let scheme, let path, !path.isEmpty else {
                throw malformed("missing or empty :scheme or :path")
            }
            try requireAuthority(
                scheme: scheme, authority: authority, host: hostValue, malformed: malformed
            )
        }
        // `:protocol` is only valid on a CONNECT request (RFC 8441 §4 / RFC 9220).
        if connectProtocol != nil, parsedMethod != .connect {
            throw malformed(":protocol is only valid on a CONNECT request")
        }
        let request = HTTPRequest(
            method: parsedMethod,
            scheme: scheme,
            authority: authority,
            path: path ?? "",
            headerFields: headerFields
        )
        return (request, connectProtocol)
    }

    /// Enforces the authority rule for schemes with a mandatory authority component (RFC 9113
    /// §8.3.1 / RFC 9114 §4.3.1).
    ///
    /// A request whose `:scheme` has a mandatory authority component — "http" and "https" — MUST
    /// carry either an `:authority` pseudo-header field or a `Host` field, and a present field MUST
    /// NOT be empty; omitting both (or an empty `:authority`) is a malformed request, a stream
    /// error of type PROTOCOL_ERROR / H3_MESSAGE_ERROR (RFC 9113 §8.1.1 / RFC 9114 §4.1.2). This
    /// is the exact shape h3spec's "mandatory pseudo-header fields are absent [HTTP/3 4.1.3]" case
    /// sends: `:method` + `:scheme https` + `:path` and nothing naming the authority.
    private static func requireAuthority<E: Error>(
        scheme: String,
        authority: String?,
        host: String?,
        malformed: (String) -> E
    ) throws(E) {
        // Scheme names are case-insensitive (RFC 3986 §3.1); the wire form is lowercase, so the
        // exact comparison is the fast path and `lowercased()` only runs for unusual spellings.
        guard isMandatoryAuthorityScheme(scheme) else {
            return
        }
        if let authority {
            guard !authority.isEmpty else {
                throw malformed("an empty :authority")
            }
            guard isValidAuthority(authority) else {
                throw malformed("invalid :authority syntax")
            }
            // RFC 9113 §8.3.1 / RFC 9114 §4.3.1 / CVE-2021-33197: when both :authority and Host
            // are sent, they MUST match (ASCII case-insensitive) — otherwise a proxy and origin
            // disagree on the target host (authority-confusion smuggling).
            if let host {
                guard !host.isEmpty, asciiCaseInsensitiveEqual(authority, host) else {
                    throw malformed(":authority and Host disagree")
                }
            }
            return
        }
        guard let host, !host.isEmpty else {
            throw malformed("a \(scheme) request without :authority or Host")
        }
        guard isValidAuthority(host) else {
            throw malformed("invalid Host syntax")
        }
    }

    /// Whether `scheme` has a mandatory authority component (RFC 9113 §8.3.1 / RFC 9114 §4.3.1).
    private static func isMandatoryAuthorityScheme(_ scheme: String) -> Bool {
        if scheme == "https" || scheme == "http" {
            return true
        }
        let lowered = scheme.lowercased()
        return lowered == "https" || lowered == "http"
    }

    /// Assigns one request pseudo-header, rejecting duplicates and unknown names (§8.3 / §4.3.1).
    private static func assignPseudo<E: Error>(
        _ field: HeaderField,
        method: inout String?,
        scheme: inout String?,
        authority: inout String?,
        path: inout String?,
        connectProtocol: inout String?,
        malformed: (String) -> E
    ) throws(E) {
        switch field.name {
            // `:method` is token-validated downstream by `HTTPMethod(rawValue:)`, which rejects controls.
            case ":method":
                try setOnce(&method, to: field.value, named: ":method", malformed)
            case ":scheme":
                try rejectControls(in: field.value, named: ":scheme", malformed)
                try setOnce(&scheme, to: field.value, named: ":scheme", malformed)
            case ":authority":
                try rejectControls(in: field.value, named: ":authority", malformed)
                try setOnce(&authority, to: field.value, named: ":authority", malformed)
            case ":path":
                try rejectControls(in: field.value, named: ":path", malformed)
                try setOnce(&path, to: field.value, named: ":path", malformed)
            case ":protocol":
                try rejectControls(in: field.value, named: ":protocol", malformed)
                try setOnce(&connectProtocol, to: field.value, named: ":protocol", malformed)
            default:
                throw malformed("unknown request pseudo-header \(field.name)")
        }
    }

    /// Rejects a pseudo-header value carrying a control, SP, or DEL octet — the bytes that enable header
    /// / log injection and response splitting (RFC 9113 §8.3.1 / RFC 9114 §4.3.1; CWE-113 / CWE-117).
    ///
    /// HPACK/QPACK literal values are decoded as raw UTF-8 and can contain CR/LF/NUL, so — unlike the
    /// HTTP/1.1 target validated at parse time — they must be screened here before reaching
    /// `HTTPRequest`, the access log, or any reflecting handler.
    private static func rejectControls<E: Error>(
        in value: String,
        named name: String,
        _ malformed: (String) -> E
    ) throws(E) {
        guard FieldValidation.isRequestTargetValue(value.utf8) else {
            throw malformed("control byte in \(name)")
        }
    }

    private static func setOnce<E: Error>(
        _ slot: inout String?,
        to value: String,
        named name: String,
        _ malformed: (String) -> E
    ) throws(E) {
        guard slot == nil else { throw malformed("duplicate \(name)") }
        slot = value
    }

    /// Validates a regular field (lowercase §8.2.1/§4.2, forbidden fields §8.2.2/§4.2, TE) and stores it.
    private static func appendRegular<E: Error>(
        _ field: HeaderField,
        to headerFields: inout HTTPFields,
        malformed: (String) -> E
    ) throws(E) {
        guard !field.name.utf8.contains(where: { $0 >= 0x41 && $0 <= 0x5A }) else {
            throw malformed("uppercase field name \(field.name)")
        }
        if field.name == "te", field.value != "trailers" {
            throw malformed("TE may only be 'trailers'")
        }
        guard !forbiddenFields.contains(field.name) else {
            throw malformed("connection-specific field \(field.name)")
        }
        guard let name = HTTPFieldName(field.name) else {
            throw malformed("invalid field name \(field.name)")
        }
        guard headerFields.append(field.value, for: name) else {
            throw malformed("invalid field value")
        }
    }

    /// Zero-allocation RFC 9110 §7.2 / RFC 3986 §3.2.2 authority check (`host [ ":" port ]`),
    /// rejecting userinfo (`@`), path/query/fragment delimiters, whitespace, and invalid ports.
    private static func isValidAuthority(_ value: String) -> Bool {
        let utf8 = value.utf8
        guard let first = utf8.first else {
            return false
        }
        var cursor = utf8.startIndex
        let end = utf8.endIndex
        if first == UInt8(ascii: "[") {
            cursor = utf8.index(after: cursor)
            let start = cursor
            while cursor < end, utf8[cursor] != UInt8(ascii: "]") {
                let b = utf8[cursor]
                guard
                    (b >= 0x30 && b <= 0x39)
                        || (b >= 0x41 && b <= 0x46)
                        || (b >= 0x61 && b <= 0x66)
                        || b == UInt8(ascii: ":")
                        || b == UInt8(ascii: ".")
                else {
                    return false
                }
                cursor = utf8.index(after: cursor)
            }
            guard cursor > start, cursor < end, utf8[cursor] == UInt8(ascii: "]") else {
                return false
            }
            cursor = utf8.index(after: cursor)
            if cursor == end {
                return true
            }
            guard utf8[cursor] == UInt8(ascii: ":") else {
                return false
            }
            return isValidPort(utf8[utf8.index(after: cursor) ..< end])
        }
        let hostStart = cursor
        while cursor < end, utf8[cursor] != UInt8(ascii: ":") {
            let b = utf8[cursor]
            guard isAuthorityHostByte(b) else {
                return false
            }
            cursor = utf8.index(after: cursor)
        }
        guard cursor > hostStart else {
            return false
        }
        if cursor == end {
            return true
        }
        return isValidPort(utf8[utf8.index(after: cursor) ..< end])
    }

    private static func isAuthorityHostByte(_ b: UInt8) -> Bool {
        if (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5A) || (b >= 0x61 && b <= 0x7A) {
            return true
        }
        switch b {
            case UInt8(ascii: "-"), UInt8(ascii: "."), UInt8(ascii: "_"), UInt8(ascii: "~"),
                UInt8(ascii: "%"), UInt8(ascii: "!"), UInt8(ascii: "$"), UInt8(ascii: "&"),
                UInt8(ascii: "'"), UInt8(ascii: "("), UInt8(ascii: ")"), UInt8(ascii: "*"),
                UInt8(ascii: "+"), UInt8(ascii: ","), UInt8(ascii: ";"), UInt8(ascii: "="):
                return true
            default:
                return false
        }
    }

    private static func isValidPort(_ slice: Substring.UTF8View) -> Bool {
        guard !slice.isEmpty else {
            return true  // RFC 3986 §3.2.3 permits an empty port after ':'
        }
        var digits = 0
        var port = 0
        for b in slice {
            guard b >= 0x30, b <= 0x39, digits < 5 else {
                return false
            }
            port = port * 10 + Int(b - 0x30)
            digits += 1
        }
        return port <= 65_535
    }

    private static func asciiCaseInsensitiveEqual(_ lhs: String, _ rhs: String) -> Bool {
        let a = lhs.utf8
        let b = rhs.utf8
        guard a.count == b.count else {
            return false
        }
        var i = a.startIndex
        var j = b.startIndex
        while i < a.endIndex {
            var x = a[i]
            var y = b[j]
            if x >= 0x41, x <= 0x5A { x &+= 0x20 }
            if y >= 0x41, y <= 0x5A { y &+= 0x20 }
            if x != y {
                return false
            }
            i = a.index(after: i)
            j = b.index(after: j)
        }
        return true
    }

    /// Validates a trailer section (RFC 9113 §8.1 / RFC 9114 §4.3): it carries no pseudo-header fields,
    /// only valid lowercase field names, no connection-specific fields (§8.2.2), and valid field values.
    ///
    /// Trailers are decoded for validity but never folded into the request, so this is the one gate that
    /// stops a peer smuggling a pseudo-header, an uppercase/connection-specific name, or CR/LF values
    /// past the engine in a trailing block.
    public static func validateTrailers<E: Error>(
        _ fields: [HeaderField],
        malformed: (String) -> E
    ) throws(E) {
        // Indexed `while` for the same reason as `makeRequest` above: `for-in` costs ~2 heap
        // allocations per element in an unoptimized build, which is what the allocation oracles measure.
        var index = 0
        while index < fields.count {
            let field = fields[index]
            index += 1
            guard !field.name.hasPrefix(":") else {
                throw malformed("pseudo-header field in trailers")
            }
            guard !field.name.utf8.contains(where: { $0 >= 0x41 && $0 <= 0x5A }) else {
                throw malformed("uppercase field name in trailers")
            }
            guard !forbiddenFields.contains(field.name) else {
                throw malformed("connection-specific field in trailers")
            }
            guard FieldValidation.isToken(field.name.utf8),
                FieldValidation.isValidFieldValue(field.value.utf8)
            else {
                throw malformed("invalid trailer field syntax")
            }
        }
    }
}
