//
//  ReadinessPollerKind.swift
//  HTTPTransport
//
//  Which kernel interface a Linux event loop waits on, and how to build its poller.
//

#if canImport(Glibc) || canImport(Musl)

    /// Which kernel interface a Linux loop waits on.
    enum ReadinessPollerKind: Sendable {
        case epoll
        case ioUring

        /// Builds the poller. `io_uring` throws where the kernel lacks or forbids it.
        func makePoller() throws(TransportError) -> any ReadinessPoller {
            switch self {
                case .epoll:
                    return try EpollPoller()
                case .ioUring:
                    #if canImport(AemiIOURing)
                        return try IOURingPoller()
                    #else
                        let reason = "the io_uring readiness loop is not built into this target"
                        throw TransportError.unsupported(reason)
                    #endif
            }
        }
    }
#endif
