//
//  DigestMiddleware.swift
//  HTTPServer
//
//  RFC 9530 HTTP Digest Fields middleware:
//    - Inbound: verifies `Content-Digest` on buffered requests using constant-time comparison,
//      failing closed with `400 Bad Request` on malformed or mismatched digests (and optionally
//      requiring `Content-Digest` on non-empty bodies).
//    - Outbound: stamps `Content-Digest` on buffered responses using the negotiated
//      `Want-Content-Digest` algorithm (or the configured default algorithm).
//

internal import Crypto
public import HTTPCore

/// Middleware that verifies inbound `Content-Digest` headers and stamps outbound `Content-Digest`
/// headers on buffered responses per RFC 9530.
public struct DigestMiddleware: HTTPMiddleware {
    /// Whether inbound requests carrying `Content-Digest` are verified (default `true`).
    public let verifyRequests: Bool
    /// Whether non-empty inbound request bodies must carry a valid `Content-Digest` (default `false`).
    public let requireRequestDigest: Bool
    /// Default algorithm stamped on outbound buffered responses (`nil` disables response stamping
    /// unless the client asks via `Want-Content-Digest`).
    public let defaultResponseAlgorithm: ContentDigest.Algorithm?
    /// Supported algorithms for verification and `Want-Content-Digest` negotiation.
    public let supportedAlgorithms: [ContentDigest.Algorithm]

    /// Creates a `Content-Digest` verification and stamping middleware (RFC 9530).
    public init(
        verifyRequests: Bool = true,
        requireRequestDigest: Bool = false,
        defaultResponseAlgorithm: ContentDigest.Algorithm? = .sha256,
        supportedAlgorithms: [ContentDigest.Algorithm] = [.sha256, .sha512]
    ) {
        self.verifyRequests = verifyRequests
        self.requireRequestDigest = requireRequestDigest
        self.defaultResponseAlgorithm = defaultResponseAlgorithm
        self.supportedAlgorithms = supportedAlgorithms
    }

    /// Computes a raw RFC 9530 digest of `bytes` using `algorithm`.
    public static func compute(
        _ bytes: [UInt8],
        algorithm: ContentDigest.Algorithm
    ) -> [UInt8] {
        switch algorithm {
            case .sha256:
                Array(SHA256.hash(data: bytes))
            case .sha512:
                Array(SHA512.hash(data: bytes))
        }
    }

    /// Computes and serializes a `Content-Digest` header value for `bytes` using `algorithm`.
    public static func headerValue(
        for bytes: [UInt8],
        algorithm: ContentDigest.Algorithm = .sha256
    ) -> String {
        let digest = compute(bytes, algorithm: algorithm)
        return (try? ContentDigest.serialize([ContentDigest.Entry(algorithm, bytes: digest)])) ?? ""
    }

    /// Verifies an inbound `Content-Digest` header against `body`, failing closed if malformed or
    /// any recognized supported algorithm disagrees.
    public func verify(headerValue: String, body: [UInt8]) -> Bool {
        guard let entries = ContentDigest.parse(headerValue), !entries.isEmpty else {
            return false
        }
        var verifiedAny = false
        for entry in entries {
            guard let alg = ContentDigest.Algorithm(rawValue: entry.algorithm),
                supportedAlgorithms.contains(alg)
            else {
                continue
            }
            let expected = Self.compute(body, algorithm: alg)
            guard ContentDigest.constantTimeEqual(expected, entry.bytes) else {
                return false
            }
            verifiedAny = true
        }
        return verifiedAny
    }

    /// Verifies inbound `Content-Digest` (when buffered) and stamps outbound `Content-Digest`.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        var passBody = body
        if verifyRequests || requireRequestDigest {
            let inboundHeader = request.headerFields[.contentDigest]
            switch body {
                case .collected(let bytes):
                    if let header = inboundHeader {
                        guard verify(headerValue: header, body: bytes) else {
                            return ServerResponse(HTTPResponse(status: .badRequest))
                        }
                    }
                    else if requireRequestDigest, !bytes.isEmpty {
                        return ServerResponse(HTTPResponse(status: .badRequest))
                    }
                    passBody = .collected(bytes)
                case .stream:
                    // Streaming request bodies are not buffered here; require explicit collection
                    // when `requireRequestDigest` is enforced.
                    if requireRequestDigest, inboundHeader == nil {
                        return ServerResponse(HTTPResponse(status: .badRequest))
                    }
            }
        }

        var response = await next.respond(to: request, body: passBody, context: context)
        // Stamp outbound `Content-Digest` on buffered responses when not already set.
        if response.stream == nil, response.head.headerFields[.contentDigest] == nil,
            response.head.status.code >= 200, response.head.status != .noContent,
            response.head.status != .notModified
        {
            let chosen: ContentDigest.Algorithm?
            if let want = request.headerFields[.wantContentDigest] {
                chosen =
                    ContentDigest.negotiate(wantHeader: want, supported: supportedAlgorithms)
                    ?? defaultResponseAlgorithm
            }
            else {
                chosen = defaultResponseAlgorithm
            }
            if let alg = chosen {
                let value = Self.headerValue(for: response.body, algorithm: alg)
                if !value.isEmpty {
                    _ = response.head.headerFields.setValue(value, for: .contentDigest)
                }
            }
        }
        return response
    }
}
