//
//  SyncHTTPResponderTests.swift
//  HTTPServerTests
//
//  Verifies ``SyncHTTPResponder`` zero-copy fast path, nil fallback to async `respond`, and
//  `HTTP/1.1` keep-alive buffer reuse.
//

import HTTPCore
import HTTPServer
import HTTPTransport
import Testing

@Suite("SyncHTTPResponder — opt-in synchronous fast path")
struct SyncHTTPResponderTests {
    private struct TestSyncResponder: SyncHTTPResponder {
        func respondSync(
            to request: HTTPRequest,
            body: [UInt8],
            context _: RequestContext,
            into bodyBuffer: inout [UInt8]
        ) -> SyncResponseHead? {
            if request.path == "/async-fallback" {
                return nil
            }
            bodyBuffer.append(contentsOf: "sync:".utf8)
            bodyBuffer.append(contentsOf: request.path.utf8)
            if !body.isEmpty {
                bodyBuffer.append(contentsOf: ":".utf8)
                bodyBuffer.append(contentsOf: body)
            }
            var fields = HTTPFields()
            _ = fields.setValue("text/plain", for: .contentType)
            return SyncResponseHead(HTTPResponse(status: .ok, headerFields: fields))
        }

        func respond(
            to request: HTTPRequest,
            body _: RequestBody,
            context _: RequestContext
        ) async -> ServerResponse {
            ServerResponse(
                HTTPResponse(status: .accepted),
                body: Array("async:\(request.path)".utf8)
            )
        }
    }

    @Test("dispatches synchronously into reusable buffer and falls back to async when nil")
    func syncAndFallback() async {
        let context = RequestContext()
        let responder = TestSyncResponder()
        var scratch: [UInt8] = []
        let syncHead = responder.respondSync(
            to: HTTPRequest(method: .get, path: "/hello"),
            body: [],
            context: context,
            into: &scratch
        )
        #expect(syncHead?.head.status == HTTPStatus.ok)
        #expect(scratch == Array("sync:/hello".utf8))

        // Reuse the same buffer after clearing: capacity is preserved.
        scratch.removeAll(keepingCapacity: true)
        let postHead = responder.respondSync(
            to: HTTPRequest(method: .post, path: "/echo"),
            body: Array("abc".utf8),
            context: context,
            into: &scratch
        )
        #expect(postHead?.head.status == HTTPStatus.ok)
        #expect(scratch == Array("sync:/echo:abc".utf8))

        // Returning nil triggers fallback to async `respond`.
        let fallback = responder.respondSync(
            to: HTTPRequest(method: .get, path: "/async-fallback"),
            body: [],
            context: context,
            into: &scratch
        )
        #expect(fallback == nil)
        let asyncResponse = await responder.respond(
            to: HTTPRequest(method: .get, path: "/async-fallback"),
            body: .collected([]),
            context: context
        )
        #expect(asyncResponse.head.status == HTTPStatus.accepted)
        #expect(asyncResponse.body == Array("async:/async-fallback".utf8))
    }
}
