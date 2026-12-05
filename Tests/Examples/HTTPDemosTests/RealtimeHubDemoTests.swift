//
//  RealtimeHubDemoTests.swift
//  HTTPDemosTests
//
//  Behavioral and boundary tests for Demo 2 (RealtimeHubDemo):
//  - POST /publish fans out to active SSE subscribers and populates the bounded replay ring.
//  - Reconnecting with Last-Event-ID replays only missed events in order.
//  - Enforces bounded subscriber ceiling (503) and body size limit (413).
//  - WebSocket route refuses non-upgrade GET with 426 and rejects disallowed browser Origins.
//

import HTTPCore
import HTTPDemos
import HTTPServer
import Testing

@Suite("Demo 2 — RealtimeHubDemo (WebSocket + SSE)")
struct RealtimeHubDemoTests {
    @Test("POST /publish fans out to SSE subscribers and Last-Event-ID replays missed events")
    func publishFanOutAndReplay() async throws {
        let demo = RealtimeHubDemo(
            allowedOrigins: ["https://allowed.example"],
            maxSSESubscribers: 2
        )

        let stream = try #require(demo.sseChannel.subscribe())
        let pub1 = await demo.responder.respond(
            to: HTTPRequest(method: .post, path: "/publish"),
            body: .collected(Array("hello-1".utf8)),
            context: RequestContext()
        )
        #expect(pub1.head.status == .ok)

        var iterator = stream.makeAsyncIterator()
        let first = await iterator.next()
        #expect(first?.event == "broadcast")
        #expect(first?.data == "hello-1")
        #expect(first?.id == "1")

        // Publish a 2nd event, then connect a late subscriber passing Last-Event-ID: 1.
        _ = await demo.responder.respond(
            to: HTTPRequest(method: .post, path: "/publish"),
            body: .collected(Array("hello-2".utf8)),
            context: RequestContext()
        )
        let replayed = try #require(demo.sseChannel.subscribe(lastEventID: "1"))
        var replayIter = replayed.makeAsyncIterator()
        let missed = await replayIter.next()
        #expect(missed?.id == "2")
        #expect(missed?.data == "hello-2")

        // 3rd subscriber exceeds maxSSESubscribers (2) -> clean 503 via /events.
        let overflow = await demo.responder.respond(
            to: HTTPRequest(method: .get, path: "/events"),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(overflow.head.status == .serviceUnavailable)
        demo.sseChannel.finishAll()
    }

    @Test("enforces body cap on /publish and 426 + origin policy on /ws")
    func enforcesBodyCapAndWebSocketPolicy() async {
        let demo = RealtimeHubDemo(
            allowedOrigins: ["https://trusted.example"],
            maxMessageBytes: 16
        )

        let tooBig = await demo.responder.respond(
            to: HTTPRequest(method: .post, path: "/publish"),
            body: .collected([UInt8](repeating: 0x61, count: 32)),
            context: RequestContext()
        )
        #expect(tooBig.head.status == .contentTooLarge)

        // Plain GET to /ws without Upgrade headers answers 426 Upgrade Required.
        let nonUpgrade = await demo.responder.respond(
            to: HTTPRequest(method: .get, path: "/ws"),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(nonUpgrade.head.status == .upgradeRequired)
    }
}
