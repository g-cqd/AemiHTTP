//
//  MiddlewareHardeningTests.swift
//  HTTPServerTests
//
//  Regression tests for Phase 1a middleware correctness, RFC, and security fixes:
//  - RangeMiddleware restating Content-Length on 206 + CVE-2011-3192 overlapping-range cap
//  - CompressionMiddleware skipping 206 Partial Content (RFC 9110 §14.1.2)
//  - ConditionalRequestMiddleware 304 preserving Vary/Expires/Date/Content-Location + streamed ETag
//  - SecurityHeadersMiddleware HTTPS-gating HSTS (RFC 6797 §7.2) + COOP/COEP/CORP/Permissions-Policy
//  - CORSMiddleware exposedHeaders, dynamic predicate, preflight Vary, and denied-origin omission
//  - DecompressionMiddleware zstd support + bomb cap
//  - MetricsMiddleware low-cardinality route pattern + unmatchedLabel
//

import HTTPCore
import HTTPZstd
import Synchronization
import Testing

@testable import HTTPServer

@Suite("Middleware — Phase 1a correctness & security hardening")
struct MiddlewareHardeningTests {
    @Test("RangeMiddleware updates Content-Length on single 206 and multipart/byteranges")
    func rangeUpdatesContentLength() async {
        let responder = ClosureResponder { _, _, _ in
            var fields = HTTPFields()
            _ = fields.setValue("10", for: .contentLength)
            _ = fields.setValue("text/plain", for: .contentType)
            return ServerResponse(
                HTTPResponse(status: .ok, headerFields: fields),
                body: Array("0123456789".utf8)
            )
        }
        .wrapped(by: RangeMiddleware())

        var singleFields = HTTPFields()
        _ = singleFields.append("bytes=2-5", for: .range)
        let single = await responder.respond(
            to: HTTPRequest(
                method: .get, scheme: "https", authority: "x", path: "/", headerFields: singleFields
            ),
            body: []
        )
        #expect(single.head.status == .partialContent)
        #expect(single.body == Array("2345".utf8))
        #expect(single.head.headerFields[.contentLength] == "4")

        var multiFields = HTTPFields()
        _ = multiFields.append("bytes=0-1, 4-5", for: .range)
        let multi = await responder.respond(
            to: HTTPRequest(
                method: .get, scheme: "https", authority: "x", path: "/", headerFields: multiFields
            ),
            body: []
        )
        #expect(multi.head.status == .partialContent)
        #expect(multi.head.headerFields[.contentLength] == String(multi.body.count))
    }

    @Test("RangeMiddleware rejects overlapping range amplification (CVE-2011-3192)")
    func rangeCapsOverlappingAmplification() async {
        let responder = ClosureResponder { _, _, _ in
            ServerResponse(HTTPResponse(status: .ok), body: Array("0123456789".utf8))
        }
        .wrapped(by: RangeMiddleware())

        // 5 overlapping full-body ranges: under maxRanges (8), but combined bytes = 50 > 10.
        var fields = HTTPFields()
        _ = fields.append("bytes=0-9, 0-9, 0-9, 0-9, 0-9", for: .range)
        let response = await responder.respond(
            to: HTTPRequest(
                method: .get, scheme: "https", authority: "x", path: "/", headerFields: fields
            ),
            body: []
        )
        #expect(response.head.status == .ok)
        #expect(response.body.count == 10)
    }

    @Test("CompressionMiddleware skips 206 Partial Content (RFC 9110 §14.1.2)")
    func compressionSkipsPartialContent() async {
        let payload = [UInt8](repeating: 0x41, count: 4_096)
        let responder = MiddlewareChain(
            [CompressionMiddleware(minimumSize: 64), RangeMiddleware()],
            terminatingAt: ClosureResponder { _, _, _ in
                var fields = HTTPFields()
                _ = fields.setValue("text/plain", for: .contentType)
                return ServerResponse(
                    HTTPResponse(status: .ok, headerFields: fields),
                    body: payload
                )
            }
        )
        var fields = HTTPFields()
        _ = fields.append("gzip", for: .acceptEncoding)
        _ = fields.append("bytes=0-2047", for: .range)
        let response = await responder.respond(
            to: HTTPRequest(
                method: .get, scheme: "https", authority: "x", path: "/", headerFields: fields
            ),
            body: []
        )
        #expect(response.head.status == .partialContent)
        #expect(response.head.headerFields[.contentEncoding] == nil)
        #expect(response.body.count == 2_048)
    }

    @Test("ConditionalRequestMiddleware 304 preserves Vary, Expires, Date, Content-Location")
    func notModifiedPreservesRFC9110Headers() async {
        let responder = ClosureResponder { _, _, _ in
            var fields = HTTPFields()
            _ = fields.setValue("\"v1\"", for: .etag)
            _ = fields.setValue("Accept-Encoding", for: .vary)
            _ = fields.append("Origin", for: .vary)
            _ = fields.setValue("Tue, 01 Jan 2030 00:00:00 GMT", for: .expires)
            _ = fields.setValue("Mon, 01 Jan 2029 00:00:00 GMT", for: .date)
            _ = fields.setValue("/canonical", for: .contentLocation)
            return ServerResponse(
                HTTPResponse(status: .ok, headerFields: fields),
                body: Array("hello".utf8)
            )
        }
        .wrapped(by: ConditionalRequestMiddleware())

        var reqFields = HTTPFields()
        _ = reqFields.append("\"v1\"", for: .ifNoneMatch)
        let response = await responder.respond(
            to: HTTPRequest(
                method: .get, scheme: "https", authority: "x", path: "/", headerFields: reqFields
            ),
            body: []
        )
        #expect(response.head.status == .notModified)
        #expect(response.head.headerFields.values(for: .vary) == ["Accept-Encoding", "Origin"])
        #expect(response.head.headerFields[.expires] == "Tue, 01 Jan 2030 00:00:00 GMT")
        #expect(response.head.headerFields[.date] == "Mon, 01 Jan 2029 00:00:00 GMT")
        #expect(response.head.headerFields[.contentLocation] == "/canonical")
    }

    @Test("ConditionalRequestMiddleware evaluates explicit ETag on streamed responses")
    func conditionalStreamedWithETag() async {
        let responder = ClosureResponder { _, _, _ in
            var fields = HTTPFields()
            _ = fields.setValue("\"stream-v1\"", for: .etag)
            return ServerResponse(
                HTTPResponse(status: .ok, headerFields: fields),
                stream: ResponseStream { writer in
                    try await writer.write(Array("hello".utf8))
                }
            )
        }
        .wrapped(by: ConditionalRequestMiddleware())

        var reqFields = HTTPFields()
        _ = reqFields.append("\"stream-v1\"", for: .ifNoneMatch)
        let response = await responder.respond(
            to: HTTPRequest(
                method: .get, scheme: "https", authority: "x", path: "/", headerFields: reqFields
            ),
            body: []
        )
        #expect(response.head.status == .notModified)
        #expect(response.stream == nil)
    }

    @Test("SecurityHeadersMiddleware suppresses HSTS on cleartext and supports COOP/COEP/CORP")
    func securityHeadersHTTPSGateAndCrossOriginIsolation() async {
        let mw = SecurityHeadersMiddleware(
            strictTransportSecurity: "max-age=31536000",
            crossOriginOpenerPolicy: "same-origin",
            crossOriginEmbedderPolicy: "require-corp",
            crossOriginResourcePolicy: "same-origin",
            permissionsPolicy: "geolocation=()"
        )
        let responder = ClosureResponder { _, _, _ in
            ServerResponse(HTTPResponse(status: .ok))
        }
        .wrapped(by: mw)

        let cleartext = await responder.respond(
            to: HTTPRequest(method: .get, scheme: "http", authority: "x", path: "/"),
            body: [],
            context: RequestContext(connection: .init(isSecure: false))
        )
        #expect(cleartext.head.headerFields[.strictTransportSecurity] == nil)
        #expect(cleartext.head.headerFields[.crossOriginOpenerPolicy] == "same-origin")
        #expect(cleartext.head.headerFields[.crossOriginEmbedderPolicy] == "require-corp")
        #expect(cleartext.head.headerFields[.crossOriginResourcePolicy] == "same-origin")
        #expect(cleartext.head.headerFields[.permissionsPolicy] == "geolocation=()")

        let secure = await responder.respond(
            to: HTTPRequest(method: .get, scheme: "https", authority: "x", path: "/"),
            body: [],
            context: RequestContext(connection: .init(isSecure: true))
        )
        #expect(secure.head.headerFields[.strictTransportSecurity] == "max-age=31536000")
    }

    @Test(
        "CORSMiddleware exposes headers, supports predicate origins, and omits allow headers on denied preflight"
    )
    func corsHardening() async {
        let cors = CORSMiddleware(
            allowedOrigin: .predicate { $0.hasSuffix(".trusted.example") },
            exposedHeaders: ["X-Request-ID", "ETag"],
            allowCredentials: true,
            maxAge: 300
        )
        let responder = ClosureResponder { _, _, _ in
            ServerResponse(HTTPResponse(status: .ok))
        }
        .wrapped(by: cors)

        // Allowed actual request gets Expose-Headers
        var okFields = HTTPFields()
        _ = okFields.append("https://app.trusted.example", for: .origin)
        let ok = await responder.respond(
            to: HTTPRequest(
                method: .get, scheme: "https", authority: "x", path: "/", headerFields: okFields
            ),
            body: []
        )
        #expect(ok.head.headerFields[.accessControlAllowOrigin] == "https://app.trusted.example")
        #expect(ok.head.headerFields[.accessControlExposeHeaders] == "X-Request-ID, ETag")

        // Denied preflight omits Allow-Methods / Allow-Headers and sets Vary
        var deniedFields = HTTPFields()
        _ = deniedFields.append("https://evil.example", for: .origin)
        _ = deniedFields.append("POST", for: .accessControlRequestMethod)
        let denied = await responder.respond(
            to: HTTPRequest(
                method: .options,
                scheme: "https",
                authority: "x",
                path: "/",
                headerFields: deniedFields
            ),
            body: []
        )
        #expect(denied.head.status == .noContent)
        #expect(denied.head.headerFields[.accessControlAllowOrigin] == nil)
        #expect(denied.head.headerFields[.accessControlAllowMethods] == nil)
        #expect(denied.head.headerFields[.accessControlAllowHeaders] == nil)
        let vary = denied.head.headerFields.values(for: .vary).joined(separator: ",").lowercased()
        #expect(vary.contains("origin"))
        #expect(vary.contains("access-control-request-method"))
        #expect(vary.contains("access-control-request-headers"))
    }

    @Test("DecompressionMiddleware decompresses zstd and enforces bomb cap")
    func decompressesZstd() async throws {
        let original = Array(String(repeating: "zstd inbound test. ", count: 60).utf8)
        let compressed = try Zstd.compress(original)
        let mw = try #require(DecompressionMiddleware(maxDecompressedSize: 64_000, maxRatio: 1_000))
        let echo = ClosureResponder { req, body, _ in
            ServerResponse(
                HTTPResponse(status: .ok, headerFields: req.headerFields),
                body: await body.collect()
            )
        }
        var fields = HTTPFields()
        _ = fields.append("zstd", for: .contentEncoding)
        let ok = await mw.respond(
            to: HTTPRequest(
                method: .post, scheme: "https", authority: "x", path: "/", headerFields: fields
            ),
            body: .collected(compressed),
            context: RequestContext(),
            next: echo
        )
        #expect(ok.head.status == .ok)
        #expect(ok.body == original)
        #expect(ok.head.headerFields[.contentEncoding] == nil)

        // Zstd bomb rejected with 413
        let bomb = try Zstd.compress([UInt8](repeating: 0, count: 100_000))
        let tight = try #require(DecompressionMiddleware(maxDecompressedSize: 64_000, maxRatio: 10))
        let rejected = await tight.respond(
            to: HTTPRequest(
                method: .post, scheme: "https", authority: "x", path: "/", headerFields: fields
            ),
            body: .collected(bomb),
            context: RequestContext(),
            next: echo
        )
        #expect(rejected.head.status == .contentTooLarge)
    }

    @Test("MetricsMiddleware records route pattern when matched and unmatchedLabel when unmatched")
    func metricsRoutePatternCardinality() async {
        final class Spy: HTTPMetrics, Sendable {
            private let state = Mutex<[String]>([])

            var paths: [String] { state.withLock(\.self) }

            deinit {
                // No teardown beyond ARC.
            }

            func record(
                method _: HTTPMethod,
                path: String,
                status _: HTTPStatus,
                duration _: Duration
            ) {
                state.withLock { $0.append(path) }
            }
        }
        let spy = Spy()
        let router = Router {
            Route.get("/items/:id") { _, _, _ in ServerResponse(HTTPResponse(status: .ok)) }
        }
        let mw = MetricsMiddleware(spy, unmatchedLabel: "<unmatched>")
        let matched = router.match(method: .get, path: "/items/42?token=secret", isUpgrade: false)
        var ctx = RequestContext()
        ctx.route = matched
        _ = await mw.respond(
            to: HTTPRequest(
                method: .get, scheme: "https", authority: "x", path: "/items/42?token=secret"
            ),
            body: .collected([]),
            context: ctx,
            next: router
        )
        _ = await mw.respond(
            to: HTTPRequest(
                method: .get, scheme: "https", authority: "x", path: "/scan/99999?a=b"
            ),
            body: .collected([]),
            context: RequestContext(),
            next: router
        )
        #expect(spy.paths == ["/items/:id", "<unmatched>"])
    }
}
