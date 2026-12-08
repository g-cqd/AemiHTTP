//
//  HTTPSTestServer.swift
//  HTTPClientTests
//
//  A local HTTPS server for client tests: the Network.framework backbone with a self-signed dev
//  identity (serverAuth, `localhost` and `127.0.0.1` SANs), its certificate handed to the test so a
//  client can pin it. `/stall` sends one chunk then goes silent; any other path answers "secure".
//

#if canImport(Network) && canImport(Security)

    internal import HTTPCore
    internal import HTTPServer
    internal import HTTPTestSupport
    internal import HTTPTransport
    internal import Synchronization
    import Testing

    enum HTTPSTestServer {
        /// A name the certificate also carries, which a ``TestProxy`` maps to this server: a
        /// loopback destination never goes through Network.framework's proxy.
        static let proxiedName = TestProxy.proxiedName

        /// One identity per process: minting it shells out to `openssl`.
        static let identity = Mutex<(tls: TransportTLS, certificateDER: [UInt8])?>(nil)

        static func serverIdentity() throws -> (
            tls: TransportTLS, certificateDER: [UInt8]
        ) {
            if let cached = identity.withLock(\.self) {
                return cached
            }
            let fresh = try DevTLSIdentity.selfSignedWithCertificate(extraDNSNames: [proxiedName])
            identity.withLock { $0 = fresh }
            return fresh
        }

        static func withServer(
            maxVersion: TLSVersion = .tlsV13,
            advertisingHTTP3: Bool = false,
            onRequest: @escaping @Sendable () -> Void = {
                // No observer.
            },
            _ body: @Sendable (UInt16, [UInt8]) async throws -> Void
        ) async throws {
            var (tls, certificate) = try serverIdentity()
            tls.minVersion = .tlsV12
            tls.maxVersion = maxVersion
            let transport = try TransportFactory.make(
                TransportConfiguration(
                    host: "127.0.0.1",
                    port: 0,
                    backbone: .networkFramework,
                    tls: tls
                )
            )
            let server = HTTPServer(
                transport: transport,
                responder: ClosureResponder { request, _, _ in
                    onRequest()
                    if request.path == "/stall" {
                        // One chunk, then silence: a stream whose server stopped sending.
                        return ServerResponse(
                            HTTPResponse(status: .ok),
                            stream: ResponseStream { writer in
                                try await writer.write(Array("first".utf8))
                                try? await Task.sleep(for: .seconds(30))
                            }
                        )
                    }
                    var head = HTTPResponse(status: .ok)
                    if advertisingHTTP3, let altSvc = HTTPFieldName("alt-svc") {
                        _ = head.headerFields.append("h3=\":9\"; ma=60", for: altSvc)
                    }
                    return ServerResponse(head, body: Array("secure".utf8))
                }
            )
            let runTask = Task { try await server.run() }
            var port: UInt16 = 0
            for _ in 0 ..< TestLivenessBudget.pollCount where port == 0 {
                port = transport.boundPort
                if port == 0 { try await Task.sleep(for: TestLivenessBudget.pollInterval) }
            }
            if port == 0 {
                // Surface why the server did not come up, not just that it did not.
                runTask.cancel()
                if case .failure(let error) = await runTask.result {
                    Issue.record("the HTTPS test server did not start: \(error)")
                }
            }
            try #require(port != 0)
            do {
                try await body(port, certificate)
            }
            catch {
                await server.shutdown(within: .milliseconds(100))
                runTask.cancel()
                throw error
            }
            await server.shutdown(within: .milliseconds(100))
            runTask.cancel()
        }
    }

#endif
