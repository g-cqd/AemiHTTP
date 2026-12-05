//
//  EdgeGatewayAndStaticDemoTests.swift
//  HTTPDemosTests
//
//  End-to-end and security-boundary tests for Demo 3 (EdgeGatewayDemo) & Demo 4
//  (StaticFilesAndTLSDemo):
//  - EdgeGatewayDemo serves static assets locally, proxies /api/* to a live backend over loopback,
//    and exports a valid Codable ServiceStack JSON document.
//  - StaticFilesAndTLSDemo serves Range (206), conditional ETag (304), precompressed sidecars,
//    and blocks symlink escape attempts outside the root directory.
//

import Foundation
import HTTPClient
import HTTPCore
import HTTPDemos
import HTTPProxy
import HTTPServer
import HTTPTestSupport
import HTTPTransport
import Testing

@Suite("Demos 3 & 4 — EdgeGatewayDemo & StaticFilesAndTLSDemo", .realNetwork)
struct EdgeGatewayAndStaticDemoTests {
    private static func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ah-demo-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @Test(
        "EdgeGatewayDemo serves static files locally and proxies /api/* to a live upstream",
        .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
    func edgeGatewayStaticAndProxyRoundTrip() async throws {
        let dir = try Self.makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        try Data("<h1>edge</h1>".utf8).write(to: dir.appendingPathComponent("index.html"))

        // Start a live upstream backend on an ephemeral loopback port.
        let backendTransport = try TransportFactory.make(
            StaticFilesAndTLSDemo.transportConfiguration(host: "127.0.0.1", port: 0)
        )
        let backend = HTTPServer(
            transport: backendTransport,
            responder: ClosureResponder { request, _, _ in
                .json(Array("{\"proxiedPath\":\"\(request.path)\"}".utf8))
            }
        )
        let backendTask = Task { try? await backend.run() }
        var backendPort: UInt16 = 0
        for _ in 0 ..< 400 where backendPort == 0 {
            backendPort = backendTransport.boundPort
            if backendPort == 0 { try await Task.sleep(for: .milliseconds(5)) }
        }
        try #require(backendPort != 0)
        defer {
            Task {
                await backend.shutdown(within: .milliseconds(100))
                backendTask.cancel()
            }
        }

        let upstream = ProxyUpstream(host: "127.0.0.1", port: backendPort)
        let demo = EdgeGatewayDemo(staticRoot: dir.path, upstreams: [upstream])

        // Static asset served directly from disk without hitting upstream.
        let staticRes = await demo.responder.respond(
            to: HTTPRequest(method: .get, path: "/index.html"),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(staticRes.head.status == .ok)
        #expect(String(decoding: staticRes.body, as: Unicode.UTF8.self) == "<h1>edge</h1>")

        // /api/ping is proxied live to the upstream server.
        let apiRes = await demo.responder.respond(
            to: HTTPRequest(method: .get, path: "/api/ping"),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(apiRes.head.status == .ok)
        let apiBytes: [UInt8]
        if let stream = apiRes.stream {
            apiBytes = try #require(await stream.collect())
        }
        else {
            apiBytes = apiRes.body
        }
        #expect(
            String(decoding: apiBytes, as: Unicode.UTF8.self)
                == #"{"proxiedPath":"/api/ping"}"#
        )

        // Sample ServiceStack round-trips through JSON cleanly.
        let stack = EdgeGatewayDemo.sampleServiceStack(
            listenPort: 0, staticDir: dir.path, upstreams: ["http://127.0.0.1:\(backendPort)"]
        )
        let encoded = try JSONEncoder().encode(stack)
        let decoded = try JSONDecoder().decode(ServiceStack.self, from: encoded)
        #expect(decoded == stack)
    }

    @Test("StaticFilesAndTLSDemo enforces Range (206), ETag (304), and symlink containment")
    func staticFilesRangeETagAndSymlinkContainment() async throws {
        let root = try Self.makeTempDir()
        let outside = try Self.makeTempDir()
        defer {
            try? FileManager.default.removeItem(at: root)
            try? FileManager.default.removeItem(at: outside)
        }
        try Data("0123456789abcdef".utf8).write(to: root.appendingPathComponent("data.txt"))
        let secretFile = outside.appendingPathComponent("secret.txt")
        try Data("TOP-SECRET".utf8).write(to: secretFile)
        try FileManager.default.createSymbolicLink(
            at: root.appendingPathComponent("escape.txt"),
            withDestinationURL: secretFile
        )

        let demo = StaticFilesAndTLSDemo(rootDirectory: root.path) { 1_750_000_000 }

        // 1. Full GET returns 200 + ETag + Accept-Ranges + security headers.
        let full = await demo.responder.respond(
            to: HTTPRequest(method: .get, path: "/data.txt"),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(full.head.status == .ok)
        #expect(full.head.headerFields[.acceptRanges] == "bytes")
        #expect(full.head.headerFields[.xContentTypeOptions] == "nosniff")
        let etag = try #require(full.head.headerFields[.etag])

        // 2. Conditional GET with matching ETag returns 304 Not Modified.
        var condFields = HTTPFields()
        _ = condFields.append(etag, for: .ifNoneMatch)
        let notMod = await demo.responder.respond(
            to: HTTPRequest(method: .get, path: "/data.txt", headerFields: condFields),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(notMod.head.status == .notModified)
        #expect(notMod.body.isEmpty)

        // 3. Byte-range request returns 206 Partial Content with exact slice.
        var rangeFields = HTTPFields()
        _ = rangeFields.append("bytes=4-9", for: .range)
        let partial = await demo.responder.respond(
            to: HTTPRequest(method: .get, path: "/data.txt", headerFields: rangeFields),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(partial.head.status == .partialContent)
        #expect(String(decoding: partial.body, as: Unicode.UTF8.self) == "456789")

        // 4. Symlink pointing outside root MUST be refused (never leaks TOP-SECRET).
        let escape = await demo.responder.respond(
            to: HTTPRequest(method: .get, path: "/escape.txt"),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(escape.head.status != .ok)
        #expect(!String(decoding: escape.body, as: Unicode.UTF8.self).contains("TOP-SECRET"))
    }
}
