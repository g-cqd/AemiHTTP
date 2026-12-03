//
//  CompressionMiddleware.swift
//  HTTPServer
//
//  Content coding (RFC 9110 §8.4.1 / §12.5.3): the response body is encoded with the client's most
//  preferred coding that we can produce — Brotli (RFC 7932), zstd (RFC 8878), or gzip (RFC 1952) —
//  selected from `Accept-Encoding` by q-value, with the server preference br > zstd > gzip breaking
//  a tie. `Content-Encoding`/`Content-Length` are updated and `Vary: Accept-Encoding` is set so
//  caches key on it. Brotli uses Darwin's level-2 encoder (the portable/Linux `libbrotlienc` shim
//  is gap G0); zstd is the vendored libzstd (`HTTPZstd`), on every build. The body-transform shape of
//  ``HTTPMiddleware``.
//
//  A streamed body is coded incrementally through a ``CompressingBodyWriter`` interposed between the
//  producer and the engine's writer, so nothing is buffered to code it; `Content-Length` is removed
//  (the coded length is not knowable ahead of the body) and h1 frames it chunked. A coding whose
//  backend has no incremental form declines rather than buffering — see ``StreamingContentEncoder``.
//

public import HTTPCore

/// Compresses eligible responses with the client's preferred content coding — Brotli or gzip
/// (RFC 9110 §8.4.1).
public struct CompressionMiddleware: HTTPMiddleware {
    private let minimumSize: Int
    private let encoders: [any ContentEncoder]

    /// Media-type fragments whose payloads are already compressed — re-encoding only adds overhead.
    private static let incompressible = [
        "image/", "video/", "audio/", "zip", "gzip", "brotli", "zstd", "compress"
    ]

    /// The built-in content codings in server-preference order — Brotli (RFC 7932), then zstd (RFC 8878, the vendored
    /// libzstd on every build), then gzip (RFC 1952).
    ///
    /// Each coding is included only on a build that can actually produce it, so the negotiator never
    /// offers one it cannot encode; the order is the br > zstd > gzip tie-break it applies on equal
    /// q-values (RFC 9110 §12.5.3).
    public static var defaultEncoders: [any ContentEncoder] {
        var encoders: [any ContentEncoder] = []
        #if canImport(Compression) || canImport(CBrotli)
            encoders.append(BrotliEncoder())
        #endif
        encoders.append(ZstdEncoder())
        encoders.append(GzipEncoder())  // gzip has an in-house backend on every build
        return encoders
    }

    /// Creates the middleware; responses below `minimumSize` octets are not compressed (default 1 KiB,
    /// since tiny bodies cost more in framing overhead than they save).
    ///
    /// `encoders` are the content codings to offer, tried in order (the earlier-listed one wins a q-value
    /// tie); a `nil` (the default) uses the platform's built-in ``defaultEncoders`` (Brotli / zstd / gzip).
    public init(
        minimumSize: Int = 1_024,
        encoders: [any ContentEncoder]? = nil
    ) {
        self.minimumSize = minimumSize
        self.encoders = encoders ?? Self.defaultEncoders
    }

    /// Delegates, then encodes the response body with the client's preferred coding when one is
    /// acceptable and the body is eligible.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        var response = await next.respond(to: request, body: body, context: context)
        guard let encoder = negotiatedEncoder(request) else {
            return response
        }
        // The representation now depends on Accept-Encoding (RFC 9110 §12.5.5), even if we skip below.
        // Set before either path branches, so a streamed and a buffered representation of the same
        // resource carry byte-identical `Vary` and a cache cannot key them differently.
        addVary(&response)
        if let stream = response.stream {
            return coded(response, stream: stream, with: encoder)
        }
        guard isEligible(response), response.body.count >= minimumSize,
            let encoded = encoder.encode(response.body), encoded.count < response.body.count
        else {
            return response
        }
        response.body = encoded
        _ = response.head.headerFields.setValue(encoder.token, for: .contentEncoding)
        _ = response.head.headerFields.setValue(String(encoded.count), for: .contentLength)
        return response
    }

    /// `response` with its streamed body coded incrementally, or unchanged when it cannot be.
    ///
    /// Three ways to decline, each leaving the body streaming uncoded rather than buffering it: the
    /// coding has no incremental backend on this build, the representation is not transformable, or the
    /// body announces a length below ``minimumSize``. A body of *unknown* length is coded — not knowing
    /// how big it is, is the reason it is streaming.
    private func coded(
        _ response: ServerResponse,
        stream: ResponseStream,
        with encoder: any ContentEncoder
    ) -> ServerResponse {
        guard let streaming = encoder as? any StreamingContentEncoder,
            isEligible(response), stream.contentLength.map({ $0 >= minimumSize }) ?? true,
            let coder = streaming.makeStream()
        else {
            return response
        }
        var response = response
        let coding = ContentCodingSession(coder)
        response.stream = ResponseStream { writer in
            // Runs on every exit, so a client that disconnects mid-body frees the codec here rather
            // than whenever the last reference to this closure happens to go.
            defer { coding.release() }
            let compressing = CompressingBodyWriter(coding: coding, downstream: writer)
            try await stream.produce(compressing)
            try await compressing.finish()
        }
        _ = response.head.headerFields.setValue(encoder.token, for: .contentEncoding)
        // The coded length is not knowable ahead of the body, and the h1 engine frames a stream chunked
        // precisely when `contentLength` is nil — but it does *not* strip a stale `Content-Length`, and
        // a response carrying both is the RFC 9112 §6.1 request-smuggling shape. Remove it here.
        response.head.headerFields.removeAll(named: .contentLength)
        return response
    }

    /// The encoder to apply for `request`, or nil to serve the representation unencoded.
    ///
    /// The best of the codings we produce that the client accepts with a non-zero quality, preferring the
    /// earlier-listed encoder on a tie (RFC 9110 §12.5.3); an absent or all-zero `Accept-Encoding` yields
    /// nil (serve `identity`).
    private func negotiatedEncoder(_ request: HTTPRequest) -> (any ContentEncoder)? {
        guard request.headerFields.contains(.acceptEncoding) else {
            return nil
        }
        // Zero-allocation fast path: scan each `Accept-Encoding` field's UTF-8 bytes directly and
        // track weights for our small fixed encoder array (typically 3: br, zstd, gzip) without
        // allocating a `[String: Double]` dictionary or calling Foundation `CharacterSet`.
        // Stack-allocated fixed 8-slot weights buffer (zero heap allocation, macOS 15.6+ & Linux).
        var explicit = FixedWeights()
        let encoderCount = min(encoders.count, 8)
        var wildcard: Double?
        for field in request.headerFields where field.name == .acceptEncoding {
            let utf8 = field.value.utf8
            if utf8.count == 8, Self.asciiEquals(utf8[...], "identity") {
                continue
            }
            var cursor = utf8.startIndex
            let end = utf8.endIndex
            while cursor < end {
                let comma = utf8[cursor ..< end].firstIndex(of: UInt8(ascii: ",")) ?? end
                let semi = utf8[cursor ..< comma].firstIndex(of: UInt8(ascii: ";")) ?? comma
                let coding = Self.trimOWS(utf8[cursor ..< semi])
                if !coding.isEmpty {
                    let weight =
                        semi < comma
                        ? Self.parseQuality(utf8[utf8.index(after: semi) ..< comma])
                        : 1.0
                    if coding.count == 1, coding[coding.startIndex] == UInt8(ascii: "*") {
                        wildcard = weight
                    }
                    else {
                        for index in 0 ..< encoderCount
                        where Self.asciiEquals(coding, encoders[index].token) {
                            explicit[index] = weight
                        }
                    }
                }
                cursor = comma < end ? utf8.index(after: comma) : end
            }
        }
        var chosen: (any ContentEncoder)?
        var best = 0.0
        for index in 0 ..< encoderCount {
            let weight = explicit[index] ?? wildcard ?? 0.0
            if weight > best {
                chosen = encoders[index]
                best = weight
            }
        }
        return chosen
    }

    private struct FixedWeights {
        var s0: Double?
        var s1: Double?
        var s2: Double?
        var s3: Double?
        var s4: Double?
        var s5: Double?
        var s6: Double?
        var s7: Double?

        subscript(_ index: Int) -> Double? {
            get {
                switch index {
                    case 0:
                        s0
                    case 1:
                        s1
                    case 2:
                        s2
                    case 3:
                        s3
                    case 4:
                        s4
                    case 5:
                        s5
                    case 6:
                        s6
                    case 7:
                        s7
                    default:
                        nil
                }
            }
            set {
                switch index {
                    case 0:
                        s0 = newValue
                    case 1:
                        s1 = newValue
                    case 2:
                        s2 = newValue
                    case 3:
                        s3 = newValue
                    case 4:
                        s4 = newValue
                    case 5:
                        s5 = newValue
                    case 6:
                        s6 = newValue
                    case 7:
                        s7 = newValue
                    default:
                        break
                }
            }
        }
    }

    private static func trimOWS(_ slice: Substring.UTF8View) -> Substring.UTF8View {
        var s = slice.startIndex
        var e = slice.endIndex
        while s < e, slice[s] == 0x20 || slice[s] == 0x09 { s = slice.index(after: s) }
        while e > s {
            let p = slice.index(before: e)
            guard slice[p] == 0x20 || slice[p] == 0x09 else { break }
            e = p
        }
        return slice[s ..< e]
    }

    private static func parseQuality(_ params: Substring.UTF8View) -> Double {
        var cursor = params.startIndex
        let end = params.endIndex
        while cursor < end {
            let next = params[cursor ..< end].firstIndex(of: UInt8(ascii: ";")) ?? end
            let tok = trimOWS(params[cursor ..< next])
            if tok.count >= 3 {
                let b0 = tok[tok.startIndex]
                let i1 = tok.index(after: tok.startIndex)
                if b0 == UInt8(ascii: "q") || b0 == UInt8(ascii: "Q"),
                    tok[i1] == UInt8(ascii: "=")
                {
                    let valStart = tok.index(after: i1)
                    if let str = String(tok[valStart ..< tok.endIndex]),
                        let value = Double(str)
                    {
                        return value
                    }
                }
            }
            cursor = next < end ? params.index(after: next) : end
        }
        return 1.0
    }

    private static func asciiEquals(_ slice: Substring.UTF8View, _ lowercasedToken: String) -> Bool
    {
        let target = lowercasedToken.utf8
        guard slice.count == target.count else {
            return false
        }
        var i = slice.startIndex
        var j = target.startIndex
        while i < slice.endIndex {
            var b = slice[i]
            if b >= 0x41, b <= 0x5A { b &+= 0x20 }
            if b != target[j] {
                return false
            }
            i = slice.index(after: i)
            j = target.index(after: j)
        }
        return true
    }

    /// Whether the representation carried by `response` may be re-encoded at all.
    ///
    /// Not already coded, not `no-transform`, and not an already-compressed media type.
    ///
    /// Size is deliberately not checked here — a streamed body may not know its own length, so each
    /// path applies ``minimumSize`` to whatever length it actually has.
    private func isEligible(_ response: ServerResponse) -> Bool {
        // RFC 9110 §14.1.2: Content-Range describes byte offsets of the selected representation;
        // re-encoding a 206 after slicing invalidates those offsets.
        guard response.head.status != .partialContent,
            !response.head.headerFields.contains(.contentEncoding)
        else {
            return false
        }
        // `Cache-Control: no-transform` forbids re-encoding the payload (RFC 9110 §5.5); it is also the
        // per-response opt-out for the BREACH-class length oracle on bodies mixing a secret with
        // attacker-reflected input.
        let cacheControl = response.head.headerFields.values(for: .cacheControl)
        guard !cacheControl.contains(where: { $0.lowercased().contains("no-transform") }) else {
            return false
        }
        guard let type = response.head.headerFields[.contentType]?.lowercased() else {
            return true
        }
        return !Self.incompressible.contains { type.contains($0) }
    }

    private func addVary(_ response: inout ServerResponse) {
        let alreadyVaries = response.head.headerFields.values(for: .vary)
            .contains { $0.lowercased().contains("accept-encoding") }
        guard !alreadyVaries else {
            return
        }
        _ = response.head.headerFields.append("Accept-Encoding", for: .vary)
    }
}
