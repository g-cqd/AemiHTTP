//
//  TrackDRFCAndResilienceTests.swift
//  HTTPServerTests
//
//  Tests for Track D:
//  - SSEEvent serialization (multi-line data, CR/LF injection stripping, comment keep-alives, response)
//  - CacheMiddleware RFC 9211 Cache-Status header
//  - RetryClientMiddleware & CircuitBreakerClientMiddleware
//

import Foundation
import HTTPCore
import Testing

@testable import HTTPServer

@Suite("Track D — SSE & RFC 9211 Cache-Status")
struct TrackDRFCAndResilienceTests {
    @Test("SSEEvent serializes multi-line data and strips CR/LF injection from event and id")
    func sseSerialization() {
        let ev = SSEEvent(
            data: "line1\nline2",
            event: "update\r\nevil: x",
            id: "42\n",
            retryMilliseconds: 3_000
        )
        let text = String(bytes: ev.serialized(), encoding: .utf8) ?? ""
        #expect(text == "event: updateevil: x\nid: 42\nretry: 3000\ndata: line1\ndata: line2\n\n")

        let comment = String(bytes: SSEEvent.comment("ping\r\n"), encoding: .utf8) ?? ""
        #expect(comment == ": ping\n\n")
    }

    @Test("SSEEvent.response produces a text/event-stream ServerResponse")
    func sseResponseStream() {
        let events = AsyncStream<SSEEvent> { continuation in
            continuation.yield(SSEEvent(data: "hello", id: "1"))
            continuation.yield(SSEEvent(data: "world", id: "2"))
            continuation.finish()
        }
        let resp = SSEEvent.response(from: events)
        #expect(resp.head.status == .ok)
        #expect(resp.head.headerFields[.contentType] == "text/event-stream")
        #expect(resp.head.headerFields[.cacheControl] == "no-cache, no-transform")
        #expect(resp.stream != nil)
    }

    @Test("CacheMiddleware attaches RFC 9211 Cache-Status on cache hits")
    func cacheStatusHeader() async {
        let cache = CacheMiddleware(maxBytes: 1_000_000) { 100 }
        let app = ClosureResponder { _, _, _ in
            var fields = HTTPFields()
            _ = fields.setValue("public, max-age=60", for: .cacheControl)
            return ServerResponse(
                HTTPResponse(status: .ok, headerFields: fields),
                body: Array("cached".utf8)
            )
        }
        .wrapped(by: cache)
        let req = HTTPRequest(method: .get, scheme: "https", authority: "ex.com", path: "/r")
        _ = await app.respond(to: req, body: [])
        let hit = await app.respond(to: req, body: [])
        #expect(hit.head.headerFields[.cacheStatus] == "aemi; hit")
    }
}
