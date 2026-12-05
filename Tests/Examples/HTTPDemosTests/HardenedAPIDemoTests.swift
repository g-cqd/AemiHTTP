//
//  HardenedAPIDemoTests.swift
//  HTTPDemosTests
//
//  High-signal behavioral and security-boundary tests for Demo 1 (HardenedAPIDemo):
//  - Rejects unauthenticated, expired, and spoofed X-Auth-Subject requests with 401/RFC 9457.
//  - Enforces strict per-owner tenant isolation (alice cannot view or delete bob's items).
//  - Enforces bounded body size (413), title validation (422), store capacity (507), and
//    deterministic rate limiting (429 + Retry-After) using an injected monotonic clock.
//  - Verifies Kubernetes /healthz, /readyz draining -> 503, and Prometheus /metrics output.
//

import AemiJSON
import Crypto
import Foundation
import HTTPAuth
import HTTPCore
import HTTPDemos
import HTTPObservability
import HTTPServer
import Synchronization
import Testing

@Suite("Demo 1 — HardenedAPIDemo")
struct HardenedAPIDemoTests {
    private static let testSecret = Array("0123456789abcdef0123456789abcdef".utf8)
    private static let fixedNow: Double = 1_750_000_000

    private static func makeHS256Token(
        subject: String,
        exp: Double = fixedNow + 300,
        aud: String = "ah-demo-api",
        iss: String = "ah-demo"
    ) -> String {
        let header = base64URL(Array(#"{"alg":"HS256","typ":"JWT"}"#.utf8))
        let payloadJSON =
            "{\"sub\":\"\(subject)\",\"aud\":\"\(aud)\",\"iss\":\"\(iss)\",\"exp\":\(Int(exp))}"
        let payload = base64URL(Array(payloadJSON.utf8))
        let signingInput = "\(header).\(payload)"
        let key = SymmetricKey(data: testSecret)
        let mac = HMAC<SHA256>.authenticationCode(for: Array(signingInput.utf8), using: key)
        return "\(signingInput).\(base64URL(Array(mac)))"
    }

    private static func base64URL(_ bytes: [UInt8]) -> String {
        Data(bytes)
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private func makeDemo(
        rateLimit: Int = 50,
        maxItems: Int = 10,
        maxBodyBytes: Int = 512,
        monotonicNanos: @escaping @Sendable () -> Int64 = { 1_000_000_000 }
    ) throws -> HardenedAPIDemo {
        let key = try #require(JWT.Key.hs256(secret: Self.testSecret))
        return HardenedAPIDemo(
            configuration: .init(
                jwtKey: key,
                limits: .init(
                    maxBodyBytes: maxBodyBytes,
                    rateLimit: rateLimit,
                    rateLimitWindow: .seconds(60),
                    maxItems: maxItems
                ),
                nowEpochSeconds: { Self.fixedNow },
                monotonicNanos: monotonicNanos
            )
        )
    }

    @Test("rejects missing token, expired token, and spoofed X-Auth-Subject header")
    func rejectsUnauthenticatedAndSpoofedRequests() async throws {
        let demo = try makeDemo()

        // Missing token + attacker-supplied X-Auth-Subject must still be refused with 401.
        var spoofed = HTTPFields()
        _ = spoofed.append("admin", for: .xAuthSubject)
        let r1 = await demo.responder.respond(
            to: HTTPRequest(method: .get, path: "/v1/me", headerFields: spoofed),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(r1.head.status == .unauthorized)
        #expect(r1.head.headerFields[.xContentTypeOptions] == "nosniff")
        #expect(r1.head.headerFields[.xRequestID] != nil)

        // Expired token must fail with 401.
        var expiredFields = HTTPFields()
        _ = expiredFields.append(
            "Bearer \(Self.makeHS256Token(subject: "alice", exp: Self.fixedNow - 10))",
            for: .authorization
        )
        let r2 = await demo.responder.respond(
            to: HTTPRequest(method: .get, path: "/v1/me", headerFields: expiredFields),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(r2.head.status == .unauthorized)
    }

    @Test("enforces per-owner tenant isolation across CRUD operations and bounded capacity")
    func enforcesTenantIsolationAndCapacity() async throws {
        let demo = try makeDemo(maxItems: 2)
        let aliceToken = Self.makeHS256Token(subject: "alice")
        let bobToken = Self.makeHS256Token(subject: "bob")

        var aliceHeaders = HTTPFields()
        _ = aliceHeaders.append("Bearer \(aliceToken)", for: .authorization)
        _ = aliceHeaders.append("application/json", for: .contentType)

        let createRes = await demo.responder.respond(
            to: HTTPRequest(method: .post, path: "/v1/items", headerFields: aliceHeaders),
            body: .collected(Array(#"{"title":"Ship v1"}"#.utf8)),
            context: RequestContext()
        )
        #expect(createRes.head.status == .created)
        let created = try AemiJSON.JSONDecoder().decode(DemoItem.self, from: createRes.body)
        #expect(created.owner == "alice")
        #expect(created.title == "Ship v1")

        // Bob must NOT see or delete Alice's item (404, never leaking existence).
        var bobHeaders = HTTPFields()
        _ = bobHeaders.append("Bearer \(bobToken)", for: .authorization)
        let bobRead = await demo.responder.respond(
            to: HTTPRequest(
                method: .get,
                path: "/v1/items/\(created.id)",
                headerFields: bobHeaders
            ),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(bobRead.head.status == .notFound)

        let bobDelete = await demo.responder.respond(
            to: HTTPRequest(
                method: .delete, path: "/v1/items/\(created.id)", headerFields: bobHeaders
            ),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(bobDelete.head.status == .notFound)

        // Control character in title -> 422 Problem Details.
        let badTitle = await demo.responder.respond(
            to: HTTPRequest(method: .post, path: "/v1/items", headerFields: aliceHeaders),
            body: .collected(Array(#"{"title":"bad\u0007bell"}"#.utf8)),
            context: RequestContext()
        )
        #expect(badTitle.head.status.code == 422)
        #expect(badTitle.head.headerFields[.contentType] == "application/problem+json")

        // Fill capacity (maxItems = 2) -> 3rd item fails with 507 Problem Details.
        let second = await demo.responder.respond(
            to: HTTPRequest(method: .post, path: "/v1/items", headerFields: aliceHeaders),
            body: .collected(Array(#"{"title":"Second"}"#.utf8)),
            context: RequestContext()
        )
        #expect(second.head.status == .created)
        let third = await demo.responder.respond(
            to: HTTPRequest(method: .post, path: "/v1/items", headerFields: aliceHeaders),
            body: .collected(Array(#"{"title":"Overflow"}"#.utf8)),
            context: RequestContext()
        )
        #expect(third.head.status.code == 507)

        // Oversized body (> 512 bytes) -> 413 Content Too Large.
        let huge = await demo.responder.respond(
            to: HTTPRequest(method: .post, path: "/v1/items", headerFields: aliceHeaders),
            body: .collected([UInt8](repeating: 0x41, count: 1_024)),
            context: RequestContext()
        )
        #expect(huge.head.status == .contentTooLarge)
    }

    @Test("enforces deterministic rate limiting, readiness draining, and Prometheus /metrics")
    func rateLimitReadinessAndMetrics() async throws {
        let clock = Mutex<Int64>(10_000_000_000)
        let demo = try makeDemo(rateLimit: 2) { clock.withLock(\.self) }

        let ready1 = await demo.responder.respond(
            to: HTTPRequest(method: .get, path: "/readyz"),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(ready1.head.status == .ok)

        demo.readiness.beginDraining()
        let ready2 = await demo.responder.respond(
            to: HTTPRequest(method: .get, path: "/readyz"),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(ready2.head.status == .serviceUnavailable)

        // 3rd request within the same frozen monotonic instant hits 429 Too Many Requests.
        let limited = await demo.responder.respond(
            to: HTTPRequest(method: .get, path: "/healthz"),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(limited.head.status == .tooManyRequests)
        #expect(limited.head.headerFields[.retryAfter] != nil)

        // Advancing monotonic clock refills the bucket; /metrics serves Prometheus exposition.
        clock.withLock { $0 += 60_000_000_000 }
        let metricsRes = await demo.responder.respond(
            to: HTTPRequest(method: .get, path: "/metrics"),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(metricsRes.head.status == .ok)
        #expect(metricsRes.head.headerFields[.contentType] == PrometheusExporter.contentType)
    }
}
