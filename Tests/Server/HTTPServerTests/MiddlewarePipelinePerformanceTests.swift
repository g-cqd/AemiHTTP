//
//  MiddlewarePipelinePerformanceTests.swift
//  HTTPServerTests
//
//  TDD verification for Strategy 7: Flattened sync/conditional-async middleware pipelines +
//  reference-backed LayeredResponder eliminating nested existential boxing & per-layer async
//  Task stack slabs while preserving exact RFC middleware semantics, short-circuiting, ordering,
//  and RouteResolver forwarding.
//

import HTTPCore
import Synchronization
import Testing

@testable import HTTPServer

@Suite("Middleware pipeline — zero-copy composition & DirectMiddleware semantics")
struct MiddlewarePipelinePerformanceTests {
    @Test("9-layer stack parity between LayeredResponder and MiddlewareChain")
    func fullStackParityBetweenLayeredAndChain() async throws {
        let router = Router {
            Route(.get, "/plaintext") { _, _, _ in
                var fields = HTTPFields()
                _ = fields.append("text/plain; charset=utf-8", for: .contentType)
                return ServerResponse(
                    HTTPResponse(status: .ok, headerFields: fields),
                    body: Array("Hello, World!".utf8)
                )
            }
            Route(.post, "/echo") { _, body, _ in
                let data = await body.collect()
                var fields = HTTPFields()
                _ = fields.append("application/json", for: .contentType)
                return ServerResponse(HTTPResponse(status: .ok, headerFields: fields), body: data)
            }
        }
        let metricsA = SpyMetrics()
        let metricsB = SpyMetrics()
        let fixedNow: @Sendable () -> Int = { 1_700_000_000 }
        let decomp = try #require(DecompressionMiddleware())

        let layered =
            router
            .layered(with: RangeMiddleware())
            .layered(with: ConditionalRequestMiddleware())
            .layered(with: CORSMiddleware())
            .layered(with: SecurityHeadersMiddleware())
            .layered(with: DateHeaderMiddleware(now: fixedNow))
            .layered(with: ServerHeaderMiddleware("test-srv"))
            .layered(with: CompressionMiddleware())
            .layered(with: decomp)
            .layered(with: MetricsMiddleware(metricsA))

        let chain = MiddlewareChain(
            [
                MetricsMiddleware(metricsB),
                decomp,
                CompressionMiddleware(),
                ServerHeaderMiddleware("test-srv"),
                DateHeaderMiddleware(now: fixedNow),
                SecurityHeadersMiddleware(),
                CORSMiddleware(),
                ConditionalRequestMiddleware(),
                RangeMiddleware()
            ],
            terminatingAt: router
        )

        var reqFields = HTTPFields()
        _ = reqFields.append("identity", for: .acceptEncoding)
        let req = HTTPRequest(method: .get, path: "/plaintext", headerFields: reqFields)

        let resA = await layered.respond(to: req, body: .collected([]), context: RequestContext())
        let resB = await chain.respond(to: req, body: .collected([]), context: RequestContext())

        #expect(resA.head.status == .ok)
        #expect(resA.head.status == resB.head.status)
        #expect(resA.body == resB.body)
        #expect(resA.head.headerFields == resB.head.headerFields)
        #expect(metricsA.records.count == 1)
        #expect(metricsB.records.count == 1)
        #expect(layered.match(method: .get, path: "/plaintext", isUpgrade: false) != nil)
        #expect(chain.match(method: .get, path: "/plaintext", isUpgrade: false) != nil)
    }

    @Test("LayeredResponder short-circuits CORS preflight and 304 without running inner layers")
    func layeredShortCircuitsCorrectly() async throws {
        let innerHits = Atomic<Int>(0)
        let router = Router {
            Route(.get, "/item") { _, _, _ in
                innerHits.add(1, ordering: .relaxed)
                return ServerResponse(HTTPResponse(status: .ok), body: Array("payload".utf8))
            }
        }
        let metrics = SpyMetrics()
        let app =
            router
            .layered(with: RangeMiddleware())
            .layered(with: ConditionalRequestMiddleware())
            .layered(with: CORSMiddleware())
            .layered(with: SecurityHeadersMiddleware())
            .layered(with: DateHeaderMiddleware { 1_700_000_000 })
            .layered(with: ServerHeaderMiddleware("test-srv"))
            .layered(with: CompressionMiddleware())
            .layered(with: MetricsMiddleware(metrics))

        var preflightFields = HTTPFields()
        _ = preflightFields.append("POST", for: .accessControlRequestMethod)
        let preflight = HTTPRequest(method: .options, path: "/item", headerFields: preflightFields)
        let preRes = await app.respond(
            to: preflight, body: .collected([]), context: RequestContext()
        )
        #expect(preRes.head.status == .noContent)
        #expect(innerHits.load(ordering: .relaxed) == 0)
        #expect(preRes.head.headerFields[.accessControlAllowOrigin] == "*")
        #expect(preRes.head.headerFields[.server] == "test-srv")

        let getReq = HTTPRequest(method: .get, path: "/item")
        let first = await app.respond(to: getReq, body: .collected([]), context: RequestContext())
        #expect(first.head.status == .ok)
        let etag = try #require(first.head.headerFields[.etag])

        var condFields = HTTPFields()
        _ = condFields.append(etag, for: .ifNoneMatch)
        let condReq = HTTPRequest(method: .get, path: "/item", headerFields: condFields)
        let second = await app.respond(to: condReq, body: .collected([]), context: RequestContext())
        #expect(second.head.status == .notModified)
        #expect(second.body.isEmpty)
        #expect(metrics.records.count == 3)
    }

    @Test("LayeredResponder memory size stays pointer-sized regardless of stack depth")
    func layeredResponderIsReferenceSmall() {
        let router = Router {
            Route(.get, "/") { _, _, _ in ServerResponse(HTTPResponse(status: .ok)) }
        }
        let app =
            router
            .layered(with: SecurityHeadersMiddleware())
            .layered(with: ServerHeaderMiddleware("srv"))
            .layered(with: CORSMiddleware())
            .layered(with: CompressionMiddleware())
            .layered(with: MetricsMiddleware(SpyMetrics()))
        #expect(MemoryLayout.size(ofValue: app) <= 16)
    }
}
