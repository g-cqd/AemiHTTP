//
//  HTTPClientHardeningTests.swift
//  HTTPClientTests
//
//  Regression tests for Phase 1b HTTPClient security & correctness fixes:
//  - connectAddressFilter (SSRF / DNS-rebinding defense in TCPClientConnector)
//  - Stripping Content-Encoding and restating Content-Length after automatic decompression
//  - Optional maxDecompressionRatio cap (CWE-409)
//

import HTTPClient
import HTTPCore
import HTTPServer
import HTTPTestSupport
import HTTPTransport
import HTTPZstd
import Testing

@Suite("HTTPClient — SSRF address filter, decoded headers, and ratio cap")
struct HTTPClientHardeningTests {
    @Test("connectAddressFilter refuses loopback at connect time (SSRF defense)")
    func connectAddressFilterBlocksLoopback() async throws {
        let router = Router {
            Route.get("/ok") { _, _, _ in
                ServerResponse(HTTPResponse(status: .ok), body: Array("hi".utf8))
            }
        }
        try await withServer(router) { port in
            var config = HTTPClientConfiguration()
            config.connectAddressFilter = { !IPPrefixSet.nonGloballyRoutable.contains($0) }
            let client = HTTPClient(configuration: config)
            defer { Task { await client.shutdown() } }

            await #expect(throws: HTTPClientError.self) {
                _ = try await client.get("http://127.0.0.1:\(port)/ok")
            }
        }
    }

    @Test(
        "automaticDecompression strips Content-Encoding, updates Content-Length, and caps ratio"
    )
    func decodedHeadersAndRatioCap() async throws {
        let plain = Array(String(repeating: "compress-me-", count: 200).utf8)
        let coded = try Zstd.compress(plain)
        let router = Router {
            Route.get("/zstd") { _, _, _ in
                var fields = HTTPFields()
                _ = fields.setValue("zstd", for: .contentEncoding)
                _ = fields.setValue(String(coded.count), for: .contentLength)
                return ServerResponse(HTTPResponse(status: .ok, headerFields: fields), body: coded)
            }
        }
        try await withServer(router) { port in
            let client = HTTPClient()
            let resp = try await client.get("http://127.0.0.1:\(port)/zstd")
            #expect(resp.body == plain)
            #expect(resp.headerFields[.contentEncoding] == nil)
            #expect(resp.headerFields[.contentLength] == String(plain.count))
            await client.shutdown()

            var tightCfg = HTTPClientConfiguration()
            tightCfg.maxDecompressionRatio = 2
            let tight = HTTPClient(configuration: tightCfg)
            await #expect(throws: HTTPClientError.self) {
                _ = try await tight.get("http://127.0.0.1:\(port)/zstd")
            }
            await tight.shutdown()

            // Default configuration enforces a non-nil decompression-bomb ratio cap (CWE-409).
            #expect(HTTPClientConfiguration().maxDecompressionRatio == 4_096)
        }
    }

    private func withServer(
        _ responder: any HTTPResponder,
        body: @Sendable (UInt16) async throws -> Void
    ) async throws {
        #if canImport(Darwin)
            let backbone = TransportBackbone.posixKqueue
        #else
            let backbone = TransportBackbone.posixEpoll
        #endif
        let transport = try TransportFactory.make(
            TransportConfiguration(host: "127.0.0.1", port: 0, backbone: backbone)
        )
        let server = HTTPServer(transport: transport, responder: responder)
        let task = Task { try await server.run() }
        var port: UInt16 = 0
        for _ in 0 ..< TestLivenessBudget.pollCount {
            let bound = transport.boundPort
            if bound != 0 {
                port = bound
                break
            }
            try await Task.sleep(for: TestLivenessBudget.pollInterval)
        }
        #expect(port != 0)
        do {
            try await body(port)
        }
        catch {
            await server.shutdown(within: .milliseconds(100))
            task.cancel()
            throw error
        }
        await server.shutdown(within: .milliseconds(100))
        task.cancel()
    }
}
