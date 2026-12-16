//
//  RequestLineParser.swift
//  HTTP1
//
//  RFC 9112 §3 — parses the request-line. Iterative and zero-copy: it reads byte ranges from a
//  `HTTPCore.ByteReader` and materializes owned strings only for the parsed components.
//

internal import AemiKernel
public import HTTPCore

/// Parses the HTTP/1.1 request-line (RFC 9112 §3).
public enum RequestLineParser {
    private static let space: UInt8 = 0x20
    private static let carriageReturn: UInt8 = 0x0D
    private static let lineFeed: UInt8 = 0x0A

    /// Parses `method SP request-target SP HTTP-version CRLF` from `reader`, advancing it past the
    /// terminating CRLF and rejecting a line longer than `maxLength`, or throws the specific
    /// ``HTTP1ParseError``.
    public static func parse(
        _ reader: inout HTTPCore.ByteReader,
        maxLength: Int = .max
    ) throws(HTTP1ParseError) -> RequestLine {
        let start = reader.position
        // RFC 9112 §2.2: a server SHOULD ignore at least one empty line received before the request-line (a client's
        // stray CRLF after a POST body). Exactly one is skipped, so the ignored prefix stays bounded.
        if reader.peek() == carriageReturn, reader.peek(ahead: 1) == lineFeed {
            _ = reader.advance(by: 2)
        }
        guard let methodRange = reader.readSlice(until: space) else { throw .malformedRequestLine }
        guard let targetRange = reader.readSlice(until: space) else { throw .malformedRequestLine }
        guard let versionRange = reader.readSlice(until: carriageReturn) else {
            throw .malformedRequestLine
        }
        // The request-line MUST terminate with CRLF; a bare CR is a framing error (RFC 9112 §2.2).
        guard reader.readByte() == lineFeed else { throw .malformedRequestLine }
        // Enforce the length budget BEFORE materializing any component (RFC 9112 §3; → 414).
        guard reader.position - start <= maxLength else { throw .requestLineTooLong }

        guard let method = HTTPMethod(validating: reader.slice(in: methodRange)) else {
            throw .invalidMethod
        }
        // Validate the borrowed target bytes BEFORE materializing them: a non-empty target free of
        // controls / DEL / whitespace. Rejecting controls closes request-line injection (a target
        // such as "/a\rb" or "/a\u{00}b" must never reach a String or downstream log).
        guard isValidRequestTarget(reader.slice(in: targetRange)) else { throw .invalidTarget }
        let target = reader.string(in: targetRange)
        guard let parsed = HTTPVersion(parsing: reader.slice(in: versionRange)), parsed.major == 1
        else {
            throw .unsupportedVersion
        }
        // RFC 9112 §2.3: a 1.x request with a minor above 1 is handled as HTTP/1.1 — never as a version for which the
        // HTTP/1.1-only rules (mandatory Host, Transfer-Encoding framing) would be skipped.
        let version: HTTPVersion = parsed.minor > 1 ? .http11 : parsed
        return RequestLine(method: method, target: target, version: version)
    }

    /// Whether `target` is a non-empty request-target free of controls, DEL, whitespace, `#` and non-ASCII octets
    /// (RFC 9112 §3.2: the target is `pchar`, `/` and `?` only; a fragment is never sent and obs-text is not a target
    /// character) — the octets that enable request-line injection, smuggling and proxy/origin disagreement.
    ///
    /// Delegates to `FieldValidation.isRequestTargetValue(_: RawSpan)` (SWAR + `AemiKernels` SIMD
    /// for long URLs/query strings), then rejects the two ranges that check admits.
    private static func isValidRequestTarget(_ target: RawSpan) -> Bool {
        guard target.byteCount > 0, FieldValidation.isRequestTargetValue(target) else {
            return false
        }
        for index in 0 ..< target.byteCount {
            let byte = target.loadU8(index)
            if byte == 0x23 || byte >= 0x80 {
                return false
            }
        }
        return true
    }
}
