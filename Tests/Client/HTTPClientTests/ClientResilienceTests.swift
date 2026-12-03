//
//  ClientResilienceTests.swift
//  HTTPClientTests
//
//  Tests for RetryClientMiddleware (idempotent retry + non-idempotent pass-through) and
//  CircuitBreakerClientMiddleware (opens after threshold consecutive failures).
//

import HTTPClient
import HTTPCore
import Synchronization
import Testing

@Suite("HTTPClient — Retry & Circuit Breaker middlewares")
struct ClientResilienceTests {
    @Test("RetryClientMiddleware retries transient GET failures and leaves POST alone")
    func retryMiddleware() async throws {
        final class Counter: Sendable {
            let value = Mutex<Int>(0)

            deinit {
                // No teardown beyond ARC.
            }

            func bump() -> Int {
                value.withLock {
                    $0 += 1
                    return $0
                }
            }
        }
        let attempts = Counter()
        let retry = RetryClientMiddleware(maxRetries: 2, baseDelay: .milliseconds(1))
        let getReq = HTTPRequest(method: .get, scheme: "https", authority: "ex.com", path: "/x")
        let response = try await retry.intercept(getReq, body: []) { _, _ in
            let n = attempts.bump()
            if n < 3 {
                return HTTPClientResponse(
                    status: .serviceUnavailable, headerFields: HTTPFields(), body: []
                )
            }
            return HTTPClientResponse(status: .ok, headerFields: HTTPFields(), body: [])
        }
        #expect(response.status == .ok)
        #expect(attempts.value.withLock(\.self) == 3)

        let postAttempts = Counter()
        let postReq = HTTPRequest(method: .post, scheme: "https", authority: "ex.com", path: "/x")
        let postResp = try await retry.intercept(postReq, body: []) { _, _ in
            _ = postAttempts.bump()
            return HTTPClientResponse(
                status: .serviceUnavailable, headerFields: HTTPFields(), body: []
            )
        }
        #expect(postResp.status == .serviceUnavailable)
        #expect(postAttempts.value.withLock(\.self) == 1)
    }

    @Test("CircuitBreakerClientMiddleware opens after threshold consecutive 5xx failures")
    func circuitBreakerOpens() async throws {
        let breaker = CircuitBreakerClientMiddleware(
            failureThreshold: 2, openDuration: .seconds(60)
        )
        let req = HTTPRequest(method: .get, scheme: "https", authority: "down.example", path: "/")
        for _ in 0 ..< 2 {
            _ = try await breaker.intercept(req, body: []) { _, _ in
                HTTPClientResponse(status: .badGateway, headerFields: HTTPFields(), body: [])
            }
        }
        await #expect(throws: HTTPClientError.self) {
            _ = try await breaker.intercept(req, body: []) { _, _ in
                HTTPClientResponse(status: .ok, headerFields: HTTPFields(), body: [])
            }
        }
    }
}
