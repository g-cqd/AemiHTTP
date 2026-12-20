//
//  TransportFactory.swift
//  HTTPTransport
//
//  Instantiates the backbone selected by a TransportConfiguration — the single switch point. A
//  backbone absent from the current build graph (platform- or flag-gated) is a configuration error
//  surfaced as a thrown ``TransportError/unsupported(_:)`` — never a trap (ADR 0002: remote or
//  configuration input must not be able to abort the process), and never a silent degrade to a
//  different backbone.
//

public import HTTPConcurrency

#if canImport(AemiIOURing)
    internal import AemiIOURing
#endif

/// Creates the ``ServerTransport`` selected by a ``TransportConfiguration``.
public enum TransportFactory {
    /// Instantiates the backbone named by `configuration.backbone`.
    ///
    /// Throws ``TransportError/unsupported(_:)`` when the selected backbone is not in this build's
    /// graph — a platform-gated backbone off its platform, or ``TransportBackbone/portableTLS``
    /// without the `HTTP_PORTABLE_TLS` build — rather than trapping or silently degrading.
    public static func make(
        _ configuration: TransportConfiguration,
        taskProvider: any TaskProvider = LiveTaskProvider()
    ) throws(TransportError) -> any ServerTransport {
        switch configuration.backbone {
            case .networkFramework:
                try makeNetworkFramework(configuration, taskProvider: taskProvider)
            case .portableTLS:
                try makePortableTLS(configuration, taskProvider: taskProvider)
            case .posixKqueue:
                try makePOSIXKqueue(configuration, taskProvider: taskProvider)
            case .posixEpoll:
                try makePOSIXEpoll(configuration, taskProvider: taskProvider)
            case .ioUring:
                try makeIOURing(configuration, taskProvider: taskProvider)
            case .posixDispatch:
                try makePOSIXDispatch(configuration, taskProvider: taskProvider)
            case .swiftSystem:
                try makeSwiftSystem(configuration, taskProvider: taskProvider)
            case .unixDomainSocket:
                try makeUnixDomainSocket(configuration, taskProvider: taskProvider)
            case .fake:
                FakeTransport()
        }
    }

    /// The UNIX-domain-socket listener mode of the platform's event-loop backbone: the kqueue
    /// machinery on Darwin, epoll on Linux (only the listener's address family differs).
    ///
    /// Requires ``TransportConfiguration/unixSocketPath`` (checked at `start()`, where binding
    /// happens).
    private static func makeUnixDomainSocket(
        _ configuration: TransportConfiguration,
        taskProvider: any TaskProvider
    ) throws(TransportError) -> any ServerTransport {
        #if canImport(Darwin)
            return POSIXKqueueTransport(configuration: configuration, taskProvider: taskProvider)
        #elseif canImport(Glibc) || canImport(Musl)
            return POSIXEpollTransport(configuration: configuration, taskProvider: taskProvider)
        #else
            throw .unsupported("the .unixDomainSocket backbone requires a POSIX platform")
        #endif
    }

    private static func makeNetworkFramework(
        _ configuration: TransportConfiguration,
        taskProvider: any TaskProvider
    ) throws(TransportError) -> any ServerTransport {
        #if canImport(Network)
            return NetworkFrameworkTransport(
                configuration: configuration,
                taskProvider: taskProvider
            )
        #else
            throw .unsupported("the .networkFramework backbone requires Apple's Network.framework")
        #endif
    }

    private static func makePOSIXKqueue(
        _ configuration: TransportConfiguration,
        taskProvider: any TaskProvider
    ) throws(TransportError) -> any ServerTransport {
        #if canImport(Darwin)
            return POSIXKqueueTransport(configuration: configuration, taskProvider: taskProvider)
        #else
            throw .unsupported("the .posixKqueue backbone is Darwin-only (Linux uses .posixEpoll)")
        #endif
    }

    private static func makePOSIXDispatch(
        _ configuration: TransportConfiguration,
        taskProvider: any TaskProvider
    ) throws(TransportError) -> any ServerTransport {
        #if canImport(Darwin)
            return POSIXDispatchTransport(configuration: configuration, taskProvider: taskProvider)
        #else
            throw .unsupported("the .posixDispatch backbone is Darwin-only (use .posixEpoll)")
        #endif
    }

    private static func makeSwiftSystem(
        _ configuration: TransportConfiguration,
        taskProvider: any TaskProvider
    ) throws(TransportError) -> any ServerTransport {
        #if canImport(Darwin)
            return SwiftSystemTransport(configuration: configuration, taskProvider: taskProvider)
        #else
            throw .unsupported("the .swiftSystem backbone is Darwin-only (Linux uses .posixEpoll)")
        #endif
    }

    private static func makePortableTLS(
        _ configuration: TransportConfiguration,
        taskProvider: any TaskProvider
    ) throws(TransportError) -> any ServerTransport {
        #if HTTP_PORTABLE_TLS_SWIFT
            return PortableTLSTransport(configuration: configuration, taskProvider: taskProvider)
        #else
            throw .unsupported(
                "the .portableTLS backbone requires building with HTTP_PORTABLE_TLS (ADR 0004)"
            )
        #endif
    }

    /// The Linux `io_uring(7)` backbone: ``POSIXEpollTransport`` with an io_uring readiness source.
    ///
    /// Thrown, not trapped, off Linux and where the running kernel does not offer io_uring.
    private static func makeIOURing(
        _ configuration: TransportConfiguration,
        taskProvider: any TaskProvider
    ) throws(TransportError) -> any ServerTransport {
        #if canImport(AemiIOURing)
            guard unsafe IOURing.isAvailable else {
                throw .unsupported(
                    "io_uring is unavailable on this kernel or forbidden by a sandbox; use .posixEpoll"
                )
            }
            return POSIXEpollTransport(configuration: configuration, taskProvider: taskProvider)
        #else
            let reason = "the .ioUring backbone is Linux-only (needs io_uring, Linux 5.13 or later)"
            throw .unsupported(reason)
        #endif
    }

    /// The Linux `epoll(7)` backbone (G0), available only on Linux.
    ///
    /// Compiled only where `Glibc` is importable; selecting ``TransportBackbone/posixEpoll`` off
    /// Linux is a configuration error — thrown, not trapped. Verified on Linux (Swift 6.5-dev /
    /// Ubuntu noble); see ``EpollEventLoop``.
    private static func makePOSIXEpoll(
        _ configuration: TransportConfiguration,
        taskProvider: any TaskProvider
    ) throws(TransportError) -> any ServerTransport {
        #if canImport(Glibc) || canImport(Musl)
            return POSIXEpollTransport(configuration: configuration, taskProvider: taskProvider)
        #else
            throw .unsupported("the .posixEpoll backbone is Linux-only (requires Glibc or Musl)")
        #endif
    }
}
