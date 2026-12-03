//
//  ServerDSLAndLiveReloadTests.swift
//  HTTPServerTests
//
//  Tests for Track C:
//  - Declarative ServerDefinition DSL (@resultBuilder, array/for/if, typed Param<T>, typed JSON body,
//    HTTPResponseConvertible, and async resolution via ServerNode.resolve)
//  - LiveReloadMiddleware HTML script injection, Content-Length update, and local origin gating
//

import Foundation
import HTTPCore
import Testing

@testable import HTTPServer

@Suite("Track C — Declarative ServerDefinition DSL & LiveReloadMiddleware")
struct ServerDSLAndLiveReloadTests {
    private struct Payload: Codable, Equatable, Sendable {
        let name: String
        let count: Int
    }

    @Test("ServerDefinition builds typed routes, loops, conditionals, JSON codecs, and async nodes")
    func declarativeServerDSL() async throws {
        let extraEndpoints = ["alpha", "beta"]
        let enableAdmin = true

        let definition = try await ServerDefinition.resolve {
            ServerHeaderMiddleware("dsl-server")

            ServerNode.get("/ping") { _, _, _ in "pong" }

            ServerNode.get("/items/:id", param: "id", as: Int.self) { _, id, _ in
                JSONResponse(Payload(name: "item", count: id))
            }

            ServerNode.post("/items", body: Payload.self) { _, payload, _ in
                JSONResponse(
                    Payload(name: payload.name.uppercased(), count: payload.count + 1),
                    status: .created
                )
            }

            for name in extraEndpoints {
                ServerNode.get("/extra/\(name)") { _, _, _ in name }
            }

            if enableAdmin {
                ServerNode.get("/admin") { _, _, _ in HTTPStatus.noContent }
            }

            ServerNode.resolve {
                try await Task.sleep(for: .milliseconds(1))
                return [ServerNode.get("/async-mounted") { _, _, _ in "resolved" }]
            }
        }

        let app = definition.responder

        let ping = await app.respond(
            to: HTTPRequest(method: .get, scheme: "https", authority: "x", path: "/ping"),
            body: []
        )
        #expect(ping.head.status == .ok)
        #expect(ping.head.headerFields[.server] == "dsl-server")
        #expect(String(bytes: ping.body, encoding: .utf8) == "pong")

        // Valid Int param -> 200 JSON; invalid Int param -> automatic 400 Problem Details
        let goodItem = await app.respond(
            to: HTTPRequest(method: .get, scheme: "https", authority: "x", path: "/items/7"),
            body: []
        )
        #expect(goodItem.head.status == .ok)
        let decoded = try AemiJSONBodyDecoder<Payload>()
            .decode(
                goodItem.body, contentType: goodItem.head.headerFields[.contentType]
            )
        #expect(decoded == Payload(name: "item", count: 7))

        let badItem = await app.respond(
            to: HTTPRequest(method: .get, scheme: "https", authority: "x", path: "/items/nope"),
            body: []
        )
        #expect(badItem.head.status == .badRequest)

        // Typed POST JSON decoding
        let bodyBytes = try AemiJSONBodyEncoder<Payload>().encode(Payload(name: "hi", count: 2))
        let created = await app.respond(
            to: HTTPRequest(method: .post, scheme: "https", authority: "x", path: "/items"),
            body: bodyBytes
        )
        #expect(created.head.status == .created)
        let createdPayload = try AemiJSONBodyDecoder<Payload>()
            .decode(
                created.body, contentType: nil
            )
        #expect(createdPayload == Payload(name: "HI", count: 3))

        // Loop + conditional + async-resolved routes all active
        let beta = await app.respond(
            to: HTTPRequest(method: .get, scheme: "https", authority: "x", path: "/extra/beta"),
            body: []
        )
        #expect(String(bytes: beta.body, encoding: .utf8) == "beta")

        let admin = await app.respond(
            to: HTTPRequest(method: .get, scheme: "https", authority: "x", path: "/admin"),
            body: []
        )
        #expect(admin.head.status == .noContent)

        let asyncRoute = await app.respond(
            to: HTTPRequest(method: .get, scheme: "https", authority: "x", path: "/async-mounted"),
            body: []
        )
        #expect(String(bytes: asyncRoute.body, encoding: .utf8) == "resolved")
    }

    @Test("LiveReloadMiddleware injects script before </body> and enforces local origin")
    func liveReloadInjection() async {
        let mw = LiveReloadMiddleware()
        let app = ClosureResponder { _, _, _ in
            var fields = HTTPFields()
            _ = fields.setValue("text/html; charset=utf-8", for: .contentType)
            return ServerResponse(
                HTTPResponse(status: .ok, headerFields: fields),
                body: Array("<html><body><h1>Hi</h1></body></html>".utf8)
            )
        }
        .wrapped(by: mw)

        let resp = await app.respond(
            to: HTTPRequest(method: .get, scheme: "http", authority: "127.0.0.1:8080", path: "/"),
            body: []
        )
        let html = String(bytes: resp.body, encoding: .utf8) ?? ""
        #expect(html.contains("/__livereload"))
        #expect(html.contains("</script></body>"))
        #expect(resp.head.headerFields[.contentLength] == String(resp.body.count))
        #expect(LiveReloadMiddleware.isLocalDevOrigin("http://localhost:8080"))
        #expect(LiveReloadMiddleware.isLocalDevOrigin("http://127.0.0.1:8080"))
        #expect(!LiveReloadMiddleware.isLocalDevOrigin("https://evil.example"))
    }
}
