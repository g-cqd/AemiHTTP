//
//  ReverseProxyResilienceTests.swift
//  HTTPProxyTests
//
//  Tests for gaps G7, G8, and G9:
//  - G7: bounded dial-failure retry (`dialRetryDuration`) recovers when a backend starts or accepts
//    after an initial `ECONNREFUSED`, and passive ejection never ejects the sole upstream.
//  - G8: `ServiceStack.SiteSpec.maxBodySize` enforces a standalone body limit without requiring
//    `maxThroughput: true`.
//  - G9: slow/long streaming responses through `ReverseProxyResponder` are not cut off by
//    `HTTPClientConfiguration.requestTimeout`.
//

import Foundation
import HTTPClient
import HTTPCore
import HTTPProxy
import HTTPServer
import HTTPTestSupport
import HTTPTransport
import Testing

@Suite(
    "ReverseProxy — retry, panic threshold, maxBodySize, long streams (G7/G8/G9)",
    .realNetwork,
    .serialized
)
struct ReverseProxyResilienceTests {
    private static var posixBackbone: TransportBackbone {
        #if canImport(Darwin)
            .posixKqueue
        #else
            .posixEpoll
        #endif
    }

    @Test(
        "G7: a single upstream is never passively ejected even after exceeding outlierFailureThreshold"
    )
    func soleUpstreamNeverEjected() async {
        // Port 1 on loopback refuses connections immediately; 5 failures exceed threshold = 3.
        let upstream = ProxyUpstream(scheme: "http", host: "127.0.0.1", port: 1)
        let proxy = ReverseProxyResponder(
            upstreams: [upstream],
            outlierFailureThreshold: 3,
            outlierEjectionDuration: .seconds(15)
        )
        let request = HTTPRequest(method: .get, path: "/check")
        let context = RequestContext()
        for _ in 0 ..< 5 {
            let response = await proxy.respond(to: request, body: .collected([]), context: context)
            #expect(response.head.status == .badGateway)
        }
        let snapshots = proxy.upstreamSnapshots()
        #expect(snapshots.count == 1)
        #expect(!snapshots[0].ejected, "the sole upstream must not be ejected")
    }

    @Test("G7: dialRetryDuration retries ECONNREFUSED until the backend starts listening")
    func dialRetryRecoversWhenBackendComesUp() async throws {
        // Reserve a free ephemeral TCP port, then close it so initial dials hit ECONNREFUSED.
        let probe = try TransportFactory.make(
            TransportConfiguration(host: "127.0.0.1", port: 0, backbone: Self.posixBackbone)
        )
        _ = try await probe.start()
        let port = probe.boundPort
        try #require(port != 0)
        await probe.shutdown()

        let upstream = ProxyUpstream(scheme: "http", host: "127.0.0.1", port: port)
        let proxy = ReverseProxyResponder(
            upstreams: [upstream],
            dialRetryDuration: .seconds(3)
        )

        // Bring the backend up on the reserved port 120 ms after the request starts.
        let delayedBackend = Task { () -> HTTPServer<ContinuousClock>? in
            try? await Task.sleep(for: .milliseconds(120))
            do {
                let transport = try TransportFactory.make(
                    TransportConfiguration(
                        host: "127.0.0.1",
                        port: port,
                        backbone: Self.posixBackbone,
                        reusePort: true
                    )
                )
                let server = HTTPServer(
                    transport: transport,
                    responder: ClosureResponder { _, _, _ in
                        ServerResponse(
                            HTTPResponse(status: .ok),
                            body: Array("recovered-after-retry".utf8)
                        )
                    }
                )
                Task { try? await server.run() }
                return server
            }
            catch {
                return nil
            }
        }

        let response = await proxy.respond(
            to: HTTPRequest(method: .get, path: "/hello"),
            body: .collected([]),
            context: RequestContext()
        )
        let stream = try #require(response.stream)
        let body = try #require(await stream.collect())

        if let server = await delayedBackend.value {
            await server.shutdown(within: .milliseconds(200))
        }

        #expect(response.head.status == .ok)
        #expect(String(bytes: body, encoding: .utf8) == "recovered-after-retry")
    }

    @Test("G8: SiteSpec.maxBodySize enforces an independent upload limit without maxThroughput")
    func standaloneMaxBodySizeEnforced() async throws {
        let backendTransport = try TransportFactory.make(
            TransportConfiguration(host: "127.0.0.1", port: 0, backbone: Self.posixBackbone)
        )
        let backend = HTTPServer(
            transport: backendTransport,
            responder: ClosureResponder { _, body, _ in
                let bytes = await body.collect()
                return ServerResponse(HTTPResponse(status: .ok), body: Array("\(bytes.count)".utf8))
            }
        )
        let backendTask = Task { try? await backend.run() }
        var backendPort: UInt16 = 0
        for _ in 0 ..< 200 {
            backendPort = backendTransport.boundPort
            if backendPort != 0 { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(backendPort != 0)
        defer {
            Task {
                await backend.shutdown(within: .milliseconds(200))
                backendTask.cancel()
            }
        }

        let json = """
            {
                "sites": [
                    {
                        "name": "bounded-upload",
                        "host": "127.0.0.1",
                        "port": 0,
                        "maxThroughput": false,
                        "maxBodySize": 2048,
                        "upstreams": ["http://127.0.0.1:\(backendPort)"]
                    }
                ]
            }
            """
        let stack = try JSONDecoder().decode(ServiceStack.self, from: Data(json.utf8))
        #expect(stack.sites.first?.maxBodySize == 2_048)

        let runtime = ServiceStackRuntime { _ in
            // Quiet during tests.
        }
        try await runtime.apply(stack)
        defer { Task { await runtime.shutdown(within: .milliseconds(300)) } }

        var proxyPort: UInt16 = 0
        for _ in 0 ..< 200 {
            proxyPort = await runtime.boundPorts()["bounded-upload"] ?? 0
            if proxyPort != 0 { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(proxyPort != 0)

        let client = HTTPClient()
        defer { Task { await client.shutdown() } }

        let smallReq = HTTPRequest(
            method: .post,
            scheme: "http",
            authority: "127.0.0.1:\(proxyPort)",
            path: "/upload"
        )
        let smallBody = [UInt8](repeating: 0x41, count: 1_500)
        let smallResp = try await client.execute(smallReq, body: smallBody)
        #expect(smallResp.status == .ok)
        #expect(String(bytes: smallResp.body, encoding: .utf8) == "1500")

        let bigBody = [UInt8](repeating: 0x42, count: 3_000)
        let bigResp = try await client.execute(smallReq, body: bigBody)
        #expect(bigResp.status.code == 413)
    }

    @Test(
        "G9: slow streaming responses longer than client requestTimeout complete intact through proxy"
    )
    func slowStreamingResponseNotCutOffByRequestTimeout() async throws {
        let backendTransport = try TransportFactory.make(
            TransportConfiguration(host: "127.0.0.1", port: 0, backbone: Self.posixBackbone)
        )
        let backend = HTTPServer(
            transport: backendTransport,
            responder: ClosureResponder { _, _, _ in
                let stream = ResponseStream { writer in
                    for index in 1 ... 4 {
                        try await Task.sleep(for: .milliseconds(100))
                        try await writer.write(Array("chunk-\(index);".utf8))
                    }
                }
                return ServerResponse(HTTPResponse(status: .ok), stream: stream)
            }
        )
        let backendTask = Task { try? await backend.run() }
        var backendPort: UInt16 = 0
        for _ in 0 ..< 200 {
            backendPort = backendTransport.boundPort
            if backendPort != 0 { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(backendPort != 0)
        defer {
            Task {
                await backend.shutdown(within: .milliseconds(200))
                backendTask.cancel()
            }
        }

        // Set requestTimeout to 150 ms while the upstream streams over ~400 ms (2.6× longer).
        var proxyClientConfig = HTTPClientConfiguration()
        proxyClientConfig.automaticDecompression = false
        proxyClientConfig.maxRedirects = 0
        proxyClientConfig.requestTimeout = .milliseconds(150)
        proxyClientConfig.streamIdleTimeout = nil
        let proxyClient = HTTPClient(configuration: proxyClientConfig)
        defer { Task { await proxyClient.shutdown() } }

        let proxy = ReverseProxyResponder(
            upstream: ProxyUpstream(scheme: "http", host: "127.0.0.1", port: backendPort),
            client: proxyClient
        )
        let response = await proxy.respond(
            to: HTTPRequest(method: .get, path: "/events"),
            body: .collected([]),
            context: RequestContext()
        )
        let stream = try #require(response.stream)
        let body = try #require(await stream.collect())

        #expect(response.head.status == .ok)
        #expect(String(bytes: body, encoding: .utf8) == "chunk-1;chunk-2;chunk-3;chunk-4;")
    }
}
