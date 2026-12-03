//
//  Phase2AemiUpgradeTests.swift
//  HTTPServerTests
//
//  Tests for Phase 2 Aemi-primitive upgrades & middleware improvements:
//  - RateLimitMiddleware GCRA smooth-rate & RateLimit/RateLimit-Policy headers (no 2x boundary burst)
//  - CacheMiddleware multi-variant Vary retention & RFC 9111 §4.4 unsafe-method invalidation
//  - AemiJSONBodyEncoder / AemiJSONBodyDecoder round-trip
//  - Router static-route O(1) index respecting dynamic-route precedence
//

import HTTPConcurrency
import HTTPCore
import Synchronization
import Testing

@testable import HTTPServer

@Suite("Phase 2 — Aemi primitives & middleware perf/correctness upgrades")
struct Phase2AemiUpgradeTests {
    private static func fixedTime() -> Int { 1_000 }

    private struct Item: Codable, Equatable, Sendable {
        let id: Int
        let name: String
    }

    @Test("RateLimitMiddleware prevents fixed-window 2x boundary burst via GCRA and emits headers")
    func rateLimitGCRAAndHeaders() async {
        final class ManualClock: Sendable {
            private let ns = Mutex<Int64>(0)

            deinit {
                // No teardown beyond ARC.
            }

            func now() -> MonotonicNanoseconds { ns.withLock(\.self) }
            func advance(ms: Int64) { ns.withLock { $0 += ms * 1_000_000 } }
        }
        let clock = ManualClock()
        let limiter = RateLimitMiddleware(
            limit: 2,
            per: .seconds(1),
            emitRateLimitHeaders: true
        ) {
            clock.now()
        }
        let app = ClosureResponder { _, _, _ in ServerResponse(HTTPResponse(status: .ok)) }
            .wrapped(by: limiter)
        let req = HTTPRequest(method: .get, scheme: "https", authority: "x", path: "/")

        // Spend 2 tokens at t = 0.9 s — at t = 1.0 s a naive fixed window would allow 2 more
        // (4 in 100 ms!). GCRA allows 0 more at t = 1.0 s because emission interval is 500 ms.
        clock.advance(ms: 900)
        let r1 = await app.respond(to: req, body: [])
        let r2 = await app.respond(to: req, body: [])
        #expect(r1.head.status == .ok)
        #expect(r2.head.status == .ok)
        #expect(r1.head.headerFields[.rateLimitPolicy] == "2;w=1")
        #expect(r2.head.headerFields[.rateLimit]?.contains("remaining=0") == true)

        clock.advance(ms: 100)  // t = 1.0 s (just crossed boundary)
        let boundary = await app.respond(to: req, body: [])
        #expect(boundary.head.status == .tooManyRequests)
        #expect(boundary.head.headerFields[.retryAfter] == "1")

        clock.advance(ms: 400)  // t = 1.4 s (500 ms since burst — 1 token refilled)
        let refilled = await app.respond(to: req, body: [])
        #expect(refilled.head.status == .ok)
    }

    @Test("CacheMiddleware keeps multiple Vary variants and invalidates on unsafe methods")
    func cacheMultiVaryAndUnsafeInvalidation() async {
        final class Counter: Sendable {
            private let value = Mutex<Int>(0)

            deinit {
                // No teardown beyond ARC.
            }

            func next() -> Int {
                value.withLock {
                    $0 += 1
                    return $0
                }
            }
        }
        let calls = Counter()
        let cache = CacheMiddleware(maxBytes: 1_000_000, now: Self.fixedTime)
        let app = ClosureResponder { req, _, _ in
            if req.method == .post {
                return ServerResponse(HTTPResponse(status: .noContent))
            }
            let n = calls.next()
            let enc = req.headerFields[.acceptEncoding] ?? "plain"
            var fields = HTTPFields()
            _ = fields.setValue("public, max-age=60", for: .cacheControl)
            _ = fields.setValue("Accept-Encoding", for: .vary)
            return ServerResponse(
                HTTPResponse(status: .ok, headerFields: fields),
                body: Array("\(enc)-\(n)".utf8)
            )
        }
        .wrapped(by: cache)

        func get(encoding: String) -> HTTPRequest {
            var f = HTTPFields()
            _ = f.setValue(encoding, for: .acceptEncoding)
            return HTTPRequest(
                method: .get, scheme: "https", authority: "ex.com", path: "/doc", headerFields: f
            )
        }

        // Populate gzip and br variants — neither should evict the other!
        let g1 = await app.respond(to: get(encoding: "gzip"), body: [])
        let b1 = await app.respond(to: get(encoding: "br"), body: [])
        let g2 = await app.respond(to: get(encoding: "gzip"), body: [])
        let b2 = await app.respond(to: get(encoding: "br"), body: [])
        #expect(g1.body == g2.body)
        #expect(b1.body == b2.body)
        #expect(g1.body != b1.body)

        // Unsafe POST invalidates GET /doc (RFC 9111 §4.4)
        let post = HTTPRequest(method: .post, scheme: "https", authority: "ex.com", path: "/doc")
        _ = await app.respond(to: post, body: [])
        let g3 = await app.respond(to: get(encoding: "gzip"), body: [])
        #expect(g3.body != g1.body)
    }

    @Test("AemiJSONBodyEncoder and AemiJSONBodyDecoder round-trip Codable models")
    func aemiJSONBodyCodecRoundTrip() throws {
        let original = Item(id: 42, name: "aemi")
        let encoded = try AemiJSONBodyEncoder<Item>().encode(original)
        let decoded = try AemiJSONBodyDecoder<Item>()
            .decode(encoded, contentType: "application/json")
        #expect(decoded == original)
    }

    @Test("Router static-route index preserves earlier dynamic-route precedence")
    func routerStaticIndexRespectsPrecedence() async {
        let router = Router {
            Route.get("/static") { _, _, _ in
                ServerResponse(HTTPResponse(status: .ok), body: Array("static".utf8))
            }
            Route.get("/items/:id") { _, _, _ in
                ServerResponse(HTTPResponse(status: .ok), body: Array("dynamic".utf8))
            }
            Route.get("/items/me") { _, _, _ in
                ServerResponse(HTTPResponse(status: .ok), body: Array("shadowed".utf8))
            }
        }
        let s = router.match(method: .get, path: "/static")
        #expect(s?.route.pattern == "/static")
        // /items/me was registered AFTER /items/:id, so /items/:id must still win!
        let d = router.match(method: .get, path: "/items/me")
        #expect(d?.route.pattern == "/items/:id")
    }
}
