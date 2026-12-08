//
//  SwiftSystemTransport.swift
//  HTTPTransport
//
//  Backbone 2 — apple/swift-system typed descriptors over the POSIX socket syscalls, driven
//  **event-driven** by the shared ``KqueueEventLoop`` (audit R4). swift-system exposes FileDescriptor
//  (read/write/close) but not socket setup, so the listener is created via the shared `POSIXSocket`
//  helper and accepted (non-blocking) sockets are wrapped in FileDescriptor. It shards across N loops
//  (one dedicated thread each): one non-blocking listening socket is accepted on the first loop, and
//  each accepted connection is assigned round-robin to a loop, then served entirely on that loop's
//  thread (its serve task pinned to the loop). The swift-system-typed twin of ``POSIXKqueueTransport``:
//  it serves to show the FileDescriptor API is not inherently blocking — the prior thread-per-connection
//  blocking model was a deliberate reference, replaced here by the event-driven path (same p50/tail as
//  the kqueue backbone). Listening, accepting, sharding and shutdown are the kqueue transport's own;
//  only the connection type differs.
//
//  Standards: TCP (RFC 9293) over IPv4 (RFC 791) via POSIX.1-2017 (IEEE Std 1003.1-2017) sockets;
//  readiness via BSD kqueue.
//

internal import Darwin
public import HTTPConcurrency
internal import SystemPackage

/// The apple/swift-system transport backbone (typed FileDescriptor I/O), sharded across N kqueue loops.
///
/// A ``POSIXKqueueTransport`` whose accepted sockets become ``SwiftSystemConnection``s.
public final class SwiftSystemTransport: ServerTransport {
    /// The backbone this transport implements.
    public let backbone: TransportBackbone = .swiftSystem

    private let kqueue: POSIXKqueueTransport

    /// Creates a swift-system transport for `configuration`.
    public init(
        configuration: TransportConfiguration,
        taskProvider: any TaskProvider = LiveTaskProvider()
    ) {
        kqueue = POSIXKqueueTransport(configuration: configuration, taskProvider: taskProvider) {
            id, fd, peer, loop, ticket in
            SwiftSystemConnection(
                id: id,
                descriptor: FileDescriptor(rawValue: fd),
                peer: peer,
                eventLoop: loop,
                admissionTicket: ticket
            )
        }
    }

    deinit {
        // No teardown beyond ARC.
    }

    /// The actual bound port (meaningful after ``start()`` returns).
    public var boundPort: UInt16 { kqueue.boundPort }

    /// The local endpoint actually bound (meaningful after ``start()`` returns).
    public var boundEndpoint: BindEndpoint? { kqueue.boundEndpoint }

    /// The loop that accepts, for tests that close a descriptor while it is parked.
    var acceptLoop: KqueueEventLoop? { kqueue.acceptLoop }

    /// Binds one non-blocking listening socket, spins up N event loops, and begins accepting.
    public func start(
        admission: ConnectionAdmission?
    ) async throws -> AsyncStream<any TransportConnection> {
        try await kqueue.start(admission: admission)
    }

    /// Stops accepting, closes the listener and every loop.
    public func shutdown() async {
        await kqueue.shutdown()
    }
}
