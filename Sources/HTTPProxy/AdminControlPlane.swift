//
//  AdminControlPlane.swift
//  HTTPProxy
//
//  Local-only UNIX-domain-socket admin & live-introspection plane (Erlang `:observer` / `recon`
//  analog) built directly on `HTTPServer` over `TransportBackbone.unixDomainSocket`.
//
//  Security boundary (CWE-668 / CWE-732): binds ONLY a filesystem UNIX socket with `chmod 0600`
//  (owner-only read/write, never exposed on TCP), serving JSON snapshots and operational actions:
//    GET  /admin/v1/status  — process, site, and upstream health snapshot
//    POST /admin/v1/reload  — triggers live responder / stack reload callback
//    POST /admin/v1/drain   — triggers graceful drain callback
//

internal import Foundation
public import HTTPConcurrency
internal import HTTPCore
internal import HTTPServer
internal import HTTPTransport

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#endif

/// Owner-only (`0600`) UNIX-domain-socket admin & live-introspection HTTP server.
public final class AdminControlPlane: Sendable {
    private let socketPath: String
    private let server: HTTPServer<ContinuousClock>
    private let transport: any ServerTransport
    private let taskProvider: any TaskProvider

    /// Creates an admin control plane bound to `socketPath`.
    public init(
        socketPath: String,
        statusProvider: @escaping @Sendable () async -> AdminStatusSnapshot,
        onReload: (@Sendable () async throws -> Void)? = nil,
        onDrain: (@Sendable () async -> Void)? = nil,
        taskProvider: any TaskProvider = LiveTaskProvider()
    ) throws {
        self.socketPath = socketPath
        self.taskProvider = taskProvider
        let router = Router {
            Route.get("/admin/v1/status") { _, _, _ in
                let snapshot = await statusProvider()
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.sortedKeys]
                guard let data = try? encoder.encode(snapshot) else {
                    return .problem(status: .internalServerError, detail: "Snapshot encode failed")
                }
                return .json(Array(data))
            }
            Route.post("/admin/v1/reload") { _, _, _ in
                guard let onReload else {
                    return .problem(
                        status: .notImplemented,
                        detail: "Reload handler not configured"
                    )
                }
                do {
                    try await onReload()
                    return .json(Array(#"{"reloaded":true}"#.utf8))
                }
                catch {
                    return .problem(status: .internalServerError, detail: "\(error)")
                }
            }
            Route.post("/admin/v1/drain") { _, _, _ in
                guard let onDrain else {
                    return .problem(status: .notImplemented, detail: "Drain handler not configured")
                }
                await onDrain()
                return .json(Array(#"{"draining":true}"#.utf8))
            }
        }
        self.transport = try TransportFactory.make(
            TransportConfiguration(
                port: 0,
                backbone: .unixDomainSocket,
                eventLoopCount: 1,
                unixSocketPath: socketPath
            ),
            taskProvider: taskProvider
        )
        self.server = HTTPServer(
            transport: transport,
            responder: router,
            limits: HTTPLimits(maxConnectionsPerClient: 16, maxConnections: 32),
            taskProvider: taskProvider
        )
    }

    deinit {
        // Call `shutdown(within:)` for deterministic teardown and socket unlink.
    }

    /// Starts the admin listener (`POSIXSocket.makeUnixListenSocket` sets mode `0600` before `listen(2)`).
    public func run() async throws {
        try await server.run()
    }

    /// Gracefully shuts down the admin control plane and removes the socket file.
    public func shutdown(within deadline: Duration = .seconds(1)) async {
        await server.shutdown(within: deadline)
        _ = unsafe unlink(socketPath)
    }

    /// Sends one HTTP/1.1 request over the local `AF_UNIX` admin socket and returns the raw wire
    /// reply (used by both `ah inspect` and integration tests).
    public static func sendRequest(  // swiftlint:disable:this cyclomatic_complexity
        socketPath: String,
        method: String,
        path: String
    ) throws -> String {
        #if canImport(Darwin)
            let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        #elseif canImport(Glibc)
            let fd = socket(AF_UNIX, Int32(SOCK_STREAM.rawValue), 0)
        #else
            let fd: Int32 = -1
        #endif
        guard fd >= 0 else {
            throw TransportError.ioFailed("failed to create AF_UNIX socket")
        }
        defer { close(fd) }
        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        _ = unsafe setsockopt(
            fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)
        )
        _ = unsafe setsockopt(
            fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)
        )
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path) - 1
        guard pathBytes.count <= maxLen else {
            throw TransportError.ioFailed("socket path exceeds AF_UNIX sun_path limit")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            pathBytes.withUnsafeBytes { src in
                if let dst = raw.baseAddress, let srcBase = src.baseAddress {
                    unsafe dst.copyMemory(from: srcBase, byteCount: pathBytes.count)
                }
            }
        }
        let connected = withUnsafePointer(to: &addr) { ptr in
            unsafe ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                unsafe connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connected == 0 else {
            throw TransportError.ioFailed(
                "cannot connect to admin socket '\(socketPath)' (errno \(errno))"
            )
        }
        let isInvalidToken: (String) -> Bool = { value in
            value.isEmpty
                || value.utf8.contains { $0 <= 0x20 || $0 == 0x7F }
        }
        guard !isInvalidToken(method), !isInvalidToken(path) else {
            throw TransportError.ioFailed("invalid admin request method or path")
        }
        let wire = Array(
            "\(method) \(path) HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                .utf8
        )
        var offset = 0
        while offset < wire.count {
            let written: Int = wire.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else {
                    return -1
                }
                return unsafe send(fd, base.advanced(by: offset), wire.count - offset, 0)
            }
            if written < 0 {
                if errno == EINTR { continue }
                throw TransportError.ioFailed("admin socket send failed (errno \(errno))")
            }
            if written == 0 {
                throw TransportError.ioFailed("admin socket closed during send")
            }
            offset += written
        }
        var reply: [UInt8] = []
        var chunk = [UInt8](repeating: 0, count: 4_096)
        let maxReplyBytes = 1 << 20
        while true {
            let n = chunk.withUnsafeMutableBytes { unsafe recv(fd, $0.baseAddress, $0.count, 0) }
            if n < 0 {
                if errno == EINTR { continue }
                throw TransportError.ioFailed("admin socket recv failed (errno \(errno))")
            }
            if n == 0 {
                break
            }
            guard reply.count + n <= maxReplyBytes else {
                throw TransportError.ioFailed(
                    "admin socket reply exceeded \(maxReplyBytes) byte cap"
                )
            }
            reply.append(contentsOf: chunk.prefix(n))
        }
        return String(decoding: reply, as: Unicode.UTF8.self)
    }
}
