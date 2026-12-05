//
//  SCMRightsHandoffTests.swift
//  HTTPTransportTests
//
//  TDD verification for Phase B: POSIX `SCM_RIGHTS` listening-descriptor handoff and
//  `TransportConfiguration.inheritedListenFD` adoption across generations with zero dropped
//  connections.
//

import HTTPCore
import HTTPTestSupport
import Testing

@testable import HTTPTransport

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#endif

@Suite("POSIX SCM_RIGHTS fd handoff & inheritedListenFD zero-drop upgrade", .realNetwork)
struct SCMRightsHandoffTests {
    @Test(
        "transfers a live listening socket via SCM_RIGHTS and serves across generation cutover",
        .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
    func scmRightsZeroDropGenerationHandoff() async throws {
        let bound = try POSIXSocket.makeListenSocket(
            host: "127.0.0.1", port: 0, nonBlocking: true, reusePort: false, backlog: 128
        )
        let listenFD = bound.descriptor
        let port = bound.port
        defer { close(listenFD) }

        var pair: [Int32] = [-1, -1]
        #if canImport(Darwin)
            let pairRC = unsafe {
                #if canImport(Glibc)
                    return unsafe socketpair(AF_UNIX, Int32(SOCK_STREAM.rawValue), 0, &pair)
                #else
                    return unsafe socketpair(AF_UNIX, SOCK_STREAM, 0, &pair)
                #endif
            }()
        #else
            let pairRC = unsafe socketpair(AF_UNIX, Int32(SOCK_STREAM.rawValue), 0, &pair)
        #endif
        #expect(pairRC == 0)
        defer {
            close(pair[0])
            close(pair[1])
        }

        try POSIXFDTransfer.send(descriptor: listenFD, over: pair[0])
        let receivedFD = try POSIXFDTransfer.receive(from: pair[1])
        #expect(receivedFD >= 0)
        #expect(receivedFD != listenFD)

        #if canImport(Darwin)
            let backbone = TransportBackbone.posixKqueue
        #else
            let backbone = TransportBackbone.posixEpoll
        #endif
        let transport = try TransportFactory.make(
            TransportConfiguration(
                host: "127.0.0.1",
                port: 0,
                backbone: backbone,
                eventLoopCount: 1,
                inheritedListenFD: receivedFD
            )
        )
        let connections = try await transport.start()
        #expect(transport.boundPort == port)

        let serveOne = Task {
            for await conn in connections {
                let data = try? await conn.receive(maxLength: 64)
                if let data {
                    try? await conn.send(Array("gen-2:".utf8) + data)
                }
                await conn.close()
                break
            }
        }

        let reply = Self.roundTrip(port: port, payload: "ping")
        #expect(reply == "gen-2:ping")

        await serveOne.value
        await transport.shutdown()
    }

    private static func roundTrip(port: UInt16, payload: String) -> String {
        let fd = {
            #if canImport(Glibc)
                return socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
            #else
                return socket(AF_INET, SOCK_STREAM, 0)
            #endif
        }()
        #expect(fd >= 0)
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = UInt32(0x7F00_0001).bigEndian
        let rc = withUnsafePointer(to: &addr) { ptr in
            unsafe ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                unsafe connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        #expect(rc == 0)
        let req = Array(payload.utf8)
        _ = req.withUnsafeBytes { unsafe send(fd, $0.baseAddress, $0.count, 0) }
        var buf = [UInt8](repeating: 0, count: 128)
        let n = buf.withUnsafeMutableBytes { unsafe recv(fd, $0.baseAddress, $0.count, 0) }
        return String(decoding: buf.prefix(max(0, n)), as: Unicode.UTF8.self)
    }
}
