//
//  PortableTLSConnectionTests.swift
//  HTTPTransportTests
//
//  Phase 2 of the portable TLS backbone (ADR 0004): proves the production byte bridge —
//  `OpenSSLTLS.serverContext` + `PortableTLSConnection` carry a real TLS 1.3 session over an accepted
//  socket and round-trip plaintext. A `socketpair` stands in for an accepted connection; the server
//  side is a `PortableTLSConnection` (its `performHandshake`/`receive`/`send`/`close` drive libssl),
//  the client side is a raw libssl peer on a background queue. The gate mirrors the other backbones'
//  `assertLoopbackEcho`: send `ping`, read it back unchanged — but end-to-end through TLS.
//
//  Gated `#if canImport(CHTTPBoringSSLShims)` — runs only in the opt-in portable build (`HTTP_PORTABLE_TLS`).
//

#if HTTP_PORTABLE_TLS_SWIFT
    #if canImport(Darwin)
        internal import Darwin
    #elseif canImport(Glibc)
        internal import Glibc
    #endif
    internal import Dispatch
    import HTTPTestSupport
    import Testing

    @testable import HTTPTransport

    @Suite("Portable TLS (vendored BoringSSL) — Phase 2 connection (ADR 0004)", .realNetwork)
    struct PortableTLSConnectionTests {
        @Test(
            "a TLS session round-trips plaintext through PortableTLSConnection over a socket",
            .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
        func connectionEchoesOverLoopback() async throws {
            let serverContext = try PortableTLSLoopback.makeServerContext(
                try PortableTLSLoopback.devTLS()
            )
            defer { serverContext.release() }

            var descriptors = [Int32](repeating: 0, count: 2)
            let paired = descriptors.withUnsafeMutableBufferPointer { buffer in
                #if canImport(Darwin)
                    socketpair(AF_UNIX, SOCK_STREAM, 0, buffer.baseAddress)
                #else
                    socketpair(AF_UNIX, Int32(SOCK_STREAM.rawValue), 0, buffer.baseAddress)
                #endif
            }
            #expect(paired == 0)
            let serverDescriptor = descriptors[0]
            let clientDescriptor = descriptors[1]

            // Server side: wrap the accepted descriptor in a PortableTLSConnection driven by
            // this build's engine on a kqueue/epoll loop (audit R4 — event-driven, non-blocking).
            POSIXSocket.setNonBlocking(serverDescriptor)
            let loop = try TLSEventLoop()
            loop.start()
            defer { loop.stop() }
            let connection = try PortableTLSLoopback.makeConnection(
                serverContext, descriptor: serverDescriptor, loop: loop
            )

            // Client side: an HTTPTLS peer that handshakes, sends "ping", and records the echo it reads.
            let client = PortableTLSLoopback.makeClient(descriptor: clientDescriptor)
            let echoed = AsyncEventProbe<[UInt8]>()
            let clientDone = AsyncEventProbe<Void>()
            DispatchQueue.global()
                .async {
                    defer { clientDone.record(()) }
                    guard client.connect() else {
                        return
                    }
                    let ping = [UInt8]("ping".utf8)
                    _ = client.write(ping)
                    let reply = client.read(upTo: 64)
                    if !reply.isEmpty {
                        echoed.record(reply)
                    }
                }
            defer {
                _ = close(clientDescriptor)
            }

            // Server drives the handshake, reads the request, echoes it.
            try await connection.performHandshake()
            let received = try await connection.receive(maxLength: 64)
            #expect(received == [UInt8]("ping".utf8))
            try await connection.send(try #require(received))

            let echoes = try await echoed.wait(forAtLeast: 1)
            #expect(echoes.first == [UInt8]("ping".utf8))
            #expect(connection.isSecure)
            await connection.close()
            _ = try? await clientDone.wait(forAtLeast: 1)
        }

        @Test(
            "a BARE child-task cancel unblocks a parked TLS receive (the receive contract)",
            .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
        func childTaskCancelUnblocksParkedReceive() async throws {
            let serverContext = try PortableTLSLoopback.makeServerContext(
                try PortableTLSLoopback.devTLS()
            )
            defer { serverContext.release() }

            var descriptors = [Int32](repeating: 0, count: 2)
            let paired = descriptors.withUnsafeMutableBufferPointer { buffer in
                #if canImport(Darwin)
                    socketpair(AF_UNIX, SOCK_STREAM, 0, buffer.baseAddress)
                #else
                    socketpair(AF_UNIX, Int32(SOCK_STREAM.rawValue), 0, buffer.baseAddress)
                #endif
            }
            #expect(paired == 0)
            let serverDescriptor = descriptors[0]
            let clientDescriptor = descriptors[1]

            POSIXSocket.setNonBlocking(serverDescriptor)
            let loop = try TLSEventLoop()
            loop.start()
            defer { loop.stop() }
            let connection = try PortableTLSLoopback.makeConnection(
                serverContext, descriptor: serverDescriptor, loop: loop
            )

            // Client side: handshake, then go silent — the server's next receive parks indefinitely.
            let client = PortableTLSLoopback.makeClient(descriptor: clientDescriptor)
            let clientDone = AsyncEventProbe<Void>()
            DispatchQueue.global()
                .async {
                    defer { clientDone.record(()) }
                    _ = client.connect()
                    // Say nothing: the point is a receive parked behind an idle peer.
                }
            defer {
                _ = close(clientDescriptor)
            }

            try await connection.performHandshake()

            // NO manual cancellation handler — the idle-watchdog shape (a cancelled CHILD task): the
            // transport itself must honor the cancel per the TransportConnection receive contract.
            let receiveTask = Task {
                try await connection.receive(maxLength: 64)
            }
            try await Task.sleep(for: .milliseconds(200))
            receiveTask.cancel()

            let unblocked = AsyncEventProbe<Void>()
            let joiner = Task {
                await #expect(throws: CancellationError.self) {
                    try await receiveTask.value
                }
                unblocked.record(())
            }
            _ = try await unblocked.wait(forAtLeast: 1)
            await joiner.value
            await connection.close()
            _ = try? await clientDone.wait(forAtLeast: 1)
        }
    }

#endif
