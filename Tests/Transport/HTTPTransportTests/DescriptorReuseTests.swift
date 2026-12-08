//
//  DescriptorReuseTests.swift
//  HTTPTransportTests
//
//  CWE-672 (operation on a resource after release) / CWE-362: a POSIX connection must never read or
//  write its descriptor NUMBER once it has closed it, because the kernel hands that number to the
//  next socket any thread opens. A send that hit EAGAIN registered writability interest after its
//  closed-check; when the connection closed and another socket took the number in between, the
//  registration attached to that socket and the rest of the response was written into it (found
//  2026-12-08 as "malformedStatusLine" in unrelated HTTP client tests running in parallel).
//
//  Resource bounds: at most `Bystanders.capacity` socket pairs are open at once, recycled on two
//  threads, and every descriptor is closed before the test returns.
//

#if canImport(Darwin) || canImport(Glibc)

    #if canImport(Darwin)
        internal import Darwin
    #elseif canImport(Glibc)
        internal import Glibc
    #endif

    import Foundation
    import HTTPTestSupport
    import Synchronization
    import Testing

    @testable import HTTPTransport

    @Suite("POSIX connections never touch a descriptor number after closing it", .realNetwork)
    struct DescriptorReuseTests {
        #if canImport(Darwin)
            static let backbones: [TransportBackbone] = [.posixKqueue, .posixDispatch, .swiftSystem]
        #else
            static let backbones: [TransportBackbone] = [.posixEpoll]
        #endif

        @Test(
            "a send interrupted by close never lands on the socket that reuses the descriptor",
            .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)),
            arguments: backbones
        )
        func closedSendNeverWritesAReusedDescriptor(_ backbone: TransportBackbone) async throws {
            let transport = try TransportFactory.make(
                TransportConfiguration(port: 0, backbone: backbone, eventLoopCount: 1)
            )
            let stream = try await transport.start(admission: nil)
            let port = transport.boundPort
            let payload = [UInt8](repeating: 0x58, count: 1_024 * 1_024)
            // Each accepted connection sends, blocks on the client's full buffer, and is closed at
            // once, while the bystander threads keep taking the numbers close releases.
            let server = Task {
                await withTaskGroup(of: Void.self) { group in
                    for await connection in stream {
                        group.addTask {
                            let send = Task { try? await connection.send(payload) }
                            await Task.yield()
                            await connection.close()
                            _ = await send.value
                        }
                    }
                }
            }
            let bystanders = ReuseBystanders()
            bystanders.run(threads: 2)
            for _ in 0 ..< 300 {
                let client = openLoopbackConnection(to: port)
                try await Task.sleep(for: .microseconds(200))
                if client >= 0 { close(client) }
            }
            let stray = await bystanders.stop()
            await transport.shutdown()
            server.cancel()
            _ = await server.value
            #expect(
                stray == 0, "a closed connection wrote \(stray) octets into a reused descriptor")
        }
    }

#endif
