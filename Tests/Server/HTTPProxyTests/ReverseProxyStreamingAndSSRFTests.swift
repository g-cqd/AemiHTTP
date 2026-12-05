import AemiProcess
import AemiRuntime
import HTTPCore
import HTTPServer
import HTTPTransport
import Testing

@testable import HTTPClient
@testable import HTTPProxy

@Suite("HTTPProxy — Incremental Streaming Pass-Through & PortableQUIC SSRF Guard")
struct ReverseProxyStreamingAndSSRFTests {
    @Test("ReverseProxyResponder streams upstream chunks incrementally via ResponseStream")
    func streamsUpstreamIncrementally() async throws {
        #if canImport(Darwin)
            let backbone = TransportBackbone.posixKqueue
        #else
            let backbone = TransportBackbone.posixEpoll
        #endif
        let backendTransport = try TransportFactory.make(
            TransportConfiguration(host: "127.0.0.1", port: 0, backbone: backbone)
        )
        let backend = HTTPServer(
            transport: backendTransport,
            responder: ClosureResponder { _, _, _ in
                let stream = ResponseStream { writer in
                    try await writer.write(Array("chunk-1\n".utf8))
                    try await writer.write(Array("chunk-2\n".utf8))
                }
                return ServerResponse(HTTPResponse(status: .ok), stream: stream)
            }
        )
        let backendTask = Task { try? await backend.run() }
        var port: UInt16 = 0
        for _ in 0 ..< 400 where port == 0 {
            port = backendTransport.boundPort
            if port == 0 { try await Task.sleep(for: .milliseconds(5)) }
        }
        try #require(port != 0)
        defer {
            Task {
                await backend.shutdown(within: .milliseconds(100))
                backendTask.cancel()
            }
        }

        let proxy = ReverseProxyResponder(
            upstreams: [ProxyUpstream(host: "127.0.0.1", port: port)]
        )
        let response = await proxy.respond(
            to: HTTPRequest(method: .get, path: "/events"),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(response.head.status == .ok)
        let stream = try #require(response.stream)
        let bytes = try #require(await stream.collect())
        #expect(String(decoding: bytes, as: UTF8.self) == "chunk-1\nchunk-2\n")
    }

    @Test("PortableQUICClientDialer enforces addressFilter before UDP connect (SSRF guard)")
    func portableQUICEnforcesAddressFilter() async {
        let dialer = PortableQUICClientDialer(
            handshakeTimeout: .seconds(2),
            addressFilter: { _ in false }
        )
        do {
            _ = try await dialer.connect(host: "127.0.0.1", port: 443, alpnProtocols: ["h3"])
            Issue.record("expected addressFilter to refuse 127.0.0.1")
        }
        catch {
            #expect("\(error)".contains("address refused by policy"))
        }
    }

    @Test(
        "ServiceStack.ProcessSpec maps maxRestarts and restartWindowSeconds into RestartIntensity")
    func processSpecMapsRestartIntensity() {
        let spec = ServiceStack.ProcessSpec(
            name: "worker",
            executable: "/bin/true",
            maxRestarts: 4,
            restartWindowSeconds: 30
        )
        let converted = spec.toSupervisorSpec()
        #expect(converted.restartIntensity?.maxRestarts == 4)
        #expect(converted.restartIntensity?.window == .seconds(30))
    }
}
