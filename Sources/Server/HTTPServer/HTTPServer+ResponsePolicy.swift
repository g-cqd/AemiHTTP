//
//  HTTPServer+ResponsePolicy.swift
//  HTTPServer
//
//  The HTTP/1.1 error-response and connection-close policy helpers, extracted from HTTPServer: map a
//  parse failure to its status (RFC 9110 §15), emit a fail-closed error response (RFC 9112 §9.6), and
//  decide whether the connection persists after an exchange (RFC 9110 §7.6.1 / RFC 9112 §9.3).
//

internal import HTTP1
internal import HTTPCore
internal import HTTPTransport

extension HTTPServer {
    func sendErrorResponse(
        for error: HTTP1ParseError,
        to connection: any TransportConnection
    ) async {
        var response = HTTPResponse(status: Self.status(for: error))
        // The server fails closed on a parse error, so it tells the peer (RFC 9112 §9.6).
        response.headerFields.append("close", for: .connection)
        let bytes = ResponseSerializer.serialize(response)
        try? await connection.send(bytes)
    }

    /// Maps a parse error to the response status it should produce (RFC 9110 §15).
    private static func status(for error: HTTP1ParseError) -> HTTPStatus {
        switch error {
            case .requestLineTooLong:
                .uriTooLong
            case .fieldTooLarge, .headerSectionTooLarge, .tooManyFields:
                .requestHeaderFieldsTooLarge
            case .bodyTooLarge:
                .contentTooLarge
            case .unsupportedVersion:
                .httpVersionNotSupported
            case .unsupportedTransferEncoding:
                // A transfer coding the server doesn't understand (RFC 9112 §6.1; audit H1-F5).
                .notImplemented
            default:
                .badRequest
        }
    }

    /// Whether the connection must close after this exchange.
    ///
    /// An explicit `close` connection-option on either message always ends persistence (RFC 9110
    /// §7.6.1). Otherwise the default follows the request version (RFC 9112 §9.3): HTTP/1.1 persists,
    /// while HTTP/1.0 closes unless the request asked to `keep-alive`.
    static func shouldClose(
        version: HTTPVersion,
        request: HTTPRequest,
        response: HTTPResponse
    ) -> Bool {
        if connectionContains(request.headerFields, "close")
            || connectionContains(response.headerFields, "close")
        {
            return true
        }
        if version.major == 1, version.minor >= 1 {
            return false
        }
        return !connectionContains(request.headerFields, "keep-alive")
    }

    /// Whether the `Connection` field's comma-separated list contains `option` (ASCII
    /// case-insensitive, OWS-trimmed) — zero allocations on every HTTP/1.1 response (RFC 9110 §7.6.1).
    private static func connectionContains(_ fields: HTTPFields, _ option: StaticString) -> Bool {
        guard fields.contains(.connection) else {
            return false
        }
        return option.withUTF8Buffer { needle in
            for field in fields where field.name == .connection {
                let utf8 = field.value.utf8
                var cursor = utf8.startIndex
                let end = utf8.endIndex
                while cursor < end {
                    let comma = utf8[cursor ..< end].firstIndex(of: UInt8(ascii: ",")) ?? end
                    var tokenStart = cursor
                    var tokenEnd = comma
                    while tokenStart < tokenEnd,
                        utf8[tokenStart] == 0x20 || utf8[tokenStart] == 0x09
                    {
                        tokenStart = utf8.index(after: tokenStart)
                    }
                    while tokenEnd > tokenStart {
                        let prev = utf8.index(before: tokenEnd)
                        guard utf8[prev] == 0x20 || utf8[prev] == 0x09 else {
                            break
                        }
                        tokenEnd = prev
                    }
                    if unsafe Self.asciiEquals(utf8[tokenStart ..< tokenEnd], needle) {
                        return true
                    }
                    cursor = comma < end ? utf8.index(after: comma) : end
                }
            }
            return false
        }
    }

    private static func asciiEquals(
        _ slice: Substring.UTF8View,
        _ lowercasedNeedle: UnsafeBufferPointer<UInt8>
    ) -> Bool {
        guard slice.count == lowercasedNeedle.count else {
            return false
        }
        var idx = slice.startIndex
        for i in 0 ..< lowercasedNeedle.count {
            var b = slice[idx]
            if b >= 0x41, b <= 0x5A { b &+= 0x20 }
            if unsafe b != lowercasedNeedle[i] {
                return false
            }
            idx = slice.index(after: idx)
        }
        return true
    }
}
