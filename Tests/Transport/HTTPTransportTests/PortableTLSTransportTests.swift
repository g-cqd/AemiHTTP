//
//  PortableTLSTransportTests.swift
//  HTTPTransportTests
//
//  Phase 3 of the portable TLS backbone (ADR 0004): the full `PortableTLSTransport` over real loopback
//  — bind, accept, handshake, surface at `.ready`. Two proofs: a libssl client negotiates ALPN `h2`
//  and round-trips bytes through the transport (deterministic, in-process), and **`curl` interops**
//  over TLS (a real non-Network.framework client — the portability proof), exchanging an HTTP/1.1
//  request/response and negotiating `http/1.1` ALPN. The `curl` test skips cleanly if `curl` is absent.
//
//  Gated `#if canImport(CHTTPBoringSSLShims)` — runs only in the opt-in portable build (`HTTP_PORTABLE_TLS`).
//

#if canImport(CHTTPBoringSSLShims)

    internal import CHTTPBoringSSL
    internal import CHTTPBoringSSLShims
    #if canImport(Darwin)
        internal import Darwin
    #elseif canImport(Glibc)
        internal import Glibc
    #endif
    internal import Dispatch
    import Foundation
    import HTTPTestSupport
    internal import Synchronization
    import Testing

    @testable import HTTPTransport

    @Suite("Portable TLS (vendored BoringSSL) — Phase 3 transport (ADR 0004)", .realNetwork)
    struct PortableTLSTransportTests {
        @Test(
            "the transport accepts a libssl client, negotiates ALPN h2, and round-trips bytes",
            .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
        func transportAcceptsHandshakesAndEchoes() async throws {
            let outcome = try await Self.roundTrip(payload: [UInt8]("ping".utf8))
            #expect(outcome.received == [UInt8]("ping".utf8))
            #expect(outcome.echoed == [UInt8]("ping".utf8))
            #expect(outcome.alpn == "h2")
        }

        @Test(
            "an accepted connection stays open after its handshake deadline task is cancelled",
            .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
        func connectionSurvivesCancelledHandshakeDeadline() async throws {
            // Pause after SSL_connect so the cancelled handshake-deadline task runs before the
            // client writes; swallowing CancellationError would close the socket during the pause.
            let payload = [UInt8]("after-pause".utf8)
            let outcome = try await Self.roundTrip(
                payload: payload,
                pauseAfterConnectMicroseconds: 150_000
            )
            #expect(outcome.received == payload)
            #expect(outcome.echoed == payload)
        }

        @Test(
            "curl interops over TLS through the transport (a real non-Network client)",
            .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
        func curlInterop() async throws {
            guard let curl = Self.which("curl") else {
                return  // no curl on this host — skip the interop proof
            }
            let transport = try Self.startedTransport()
            let connections = try await transport.start()
            let port = transport.boundPort
            #expect(port != 0)

            let serverALPN = Mutex<String?>(nil)
            let server = Task {
                var iterator = connections.makeAsyncIterator()
                guard let connection = await iterator.next() else {
                    return
                }
                serverALPN.withLock { $0 = connection.negotiatedApplicationProtocol }
                _ = try? await connection.receive(maxLength: 4_096)  // curl's HTTP request
                let response =
                    "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong"
                try? await connection.send([UInt8](response.utf8))
                await connection.close()
            }
            defer {
                server.cancel()
                Task { await transport.shutdown() }
            }

            let output = try Self.run(curl, ["-sk", "--http1.1", "https://127.0.0.1:\(port)/"])
            #expect(output.contains("pong"))
            #expect(serverALPN.withLock(\.self) == "http/1.1")
            await transport.shutdown()
        }

        @Test(
            "the transport reports the realized bound endpoint, read back from the kernel",
            .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
        func boundEndpointReportsTheRealizedListener() async throws {
            let transport = try Self.startedTransport()
            let connections = try await transport.start()
            let endpoint = try #require(
                transport.boundEndpoint,
                "PortableTLS reported no bound endpoint after start()"
            )
            #expect(endpoint.family == .ipv4)
            #expect(endpoint.address == "127.0.0.1")
            #expect(endpoint.port != 0)
            #expect(endpoint.port == transport.boundPort)
            await transport.shutdown()
            withExtendedLifetime(connections) {
                // Held until the listener is down, so the stream's `onTermination` shutdown does not
                // race the explicit one mid-assertion.
            }
        }

        // MARK: - Helpers

        /// Starts a transport, connects a libssl client, optionally pauses after `SSL_connect`,
        /// sends `payload` and returns what the server received, what echoed back, and ALPN.
        private static func roundTrip(
            payload: [UInt8],
            pauseAfterConnectMicroseconds: useconds_t = 0
        ) async throws -> (received: [UInt8]?, echoed: [UInt8]?, alpn: String?) {
            let transport = try startedTransport()
            let connections = try await transport.start()
            let port = transport.boundPort
            #expect(port != 0)

            let serverALPN = Mutex<String?>(nil)
            let server = Task { () -> [UInt8]? in
                var iterator = connections.makeAsyncIterator()
                guard let connection = await iterator.next() else {
                    return nil
                }
                serverALPN.withLock { $0 = connection.negotiatedApplicationProtocol }
                let received = try? await connection.receive(maxLength: 64)
                if let received {
                    try? await connection.send(received)
                }
                await connection.close()
                return received
            }

            let echoed = AsyncEventProbe<[UInt8]>()
            DispatchQueue.global()
                .async {
                    let descriptor = CHTTPBoringSSLShims_connect_loopback(port)
                    guard descriptor >= 0,
                        let context = SSL_CTX_new(TLS_client_method())
                    else {
                        echoed.record([])
                        return
                    }
                    defer { SSL_CTX_free(context) }
                    SSL_CTX_set_verify(context, SSL_VERIFY_NONE, nil)
                    _ = CHTTPBoringSSLShims_set_client_alpn(context)
                    guard let ssl = SSL_new(context) else {
                        _ = close(descriptor)
                        echoed.record([])
                        return
                    }
                    defer {
                        SSL_free(ssl)
                        _ = close(descriptor)
                    }
                    SSL_set_fd(ssl, descriptor)
                    guard SSL_connect(ssl) == 1 else {
                        echoed.record([])
                        return
                    }
                    if pauseAfterConnectMicroseconds > 0 {
                        usleep(pauseAfterConnectMicroseconds)
                    }
                    _ = payload.withUnsafeBytes {
                        SSL_write(ssl, $0.baseAddress, Int32($0.count))
                    }
                    var buffer = [UInt8](repeating: 0, count: 64)
                    let count = buffer.withUnsafeMutableBytes {
                        SSL_read(ssl, $0.baseAddress, Int32($0.count))
                    }
                    echoed.record(count > 0 ? Array(buffer.prefix(Int(count))) : [])
                }

            let received = await server.value
            let reply = try await echoed.wait(forAtLeast: 1).first
            await transport.shutdown()
            return (received, reply, serverALPN.withLock(\.self))
        }

        /// A `PortableTLSTransport` on an ephemeral port with a fresh dev identity (ALPN h2 / http1.1).
        private static func startedTransport() throws -> PortableTLSTransport {
            let identity = try PortableTLSLoopback.devTLS()
            let configuration = TransportConfiguration(
                port: 0, backbone: .portableTLS, tls: identity
            )
            return PortableTLSTransport(configuration: configuration)
        }

        /// The first executable named `tool` on the common paths, or `nil` if none is installed.
        private static func which(_ tool: String) -> String? {
            let candidates = [
                "/usr/bin/\(tool)", "/opt/homebrew/bin/\(tool)", "/usr/local/bin/\(tool)"
            ]
            return candidates.first { FileManager.default.isExecutableFile(atPath: $0) }
        }

        /// Runs `executable` with `arguments`, returning its standard output.
        private static func run(_ executable: String, _ arguments: [String]) throws -> String {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: executable)
            process.arguments = arguments
            let output = Pipe()
            process.standardOutput = output
            process.standardError = Pipe()
            try process.run()
            let data = output.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return String(decoding: data, as: Unicode.UTF8.self)
        }
    }

#endif
