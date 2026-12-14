import HTTPTransport
import Synchronization

/// Controllable in-memory transport simulating a dead underlying connection whose `receive`
/// remains parked (as a failed `NWConnection` whose `stateUpdateHandler` was not invoked) while
/// `send` fails with an I/O error or `CancellationError`.
final class FaultyH2Transport: UnleasedTransportConnection, Sendable {
    struct State {
        var sendCount = 0
        var failSendAt: Int?
        var failWithCancellation = false
        var blockSendAt: Int?
        var blockedSendContinuation: CheckedContinuation<Void, any Error>?
        var receiveContinuation: CheckedContinuation<[UInt8]?, any Error>?
        var cancelled = false
        var closed = false
    }

    let id = TransportConnectionID(1)
    let peer = TransportAddress(host: "127.0.0.1", port: 443)
    let negotiatedApplicationProtocol: String? = "h2"
    let isSecure = true
    let tlsPeerSubject: String? = nil
    let tlsPeerIdentity: TLSPeerIdentity? = nil

    private let state: Mutex<State>

    deinit {
        // Test double.
    }

    init(failSendAt: Int? = nil, failWithCancellation: Bool = false, blockSendAt: Int? = nil) {
        self.state = Mutex(
            State(
                failSendAt: failSendAt,
                failWithCancellation: failWithCancellation,
                blockSendAt: blockSendAt
            )
        )
    }

    var sendCount: Int { state.withLock(\.sendCount) }
    var isCancelled: Bool { state.withLock(\.cancelled) }
    var isClosed: Bool { state.withLock(\.closed) }

    func failBlockedSend(with error: any Error) {
        let cont: CheckedContinuation<Void, any Error>? = state.withLock { st in
            let current = st.blockedSendContinuation
            st.blockedSendContinuation = nil
            return current
        }
        cont?.resume(throwing: error)
    }

    func waitUntilSendBlocked() async {
        while state.withLock({ $0.blockedSendContinuation == nil }) {
            await Task.yield()
        }
    }

    func receive(maxLength _: Int) async throws -> [UInt8]? {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let alreadyCancelled: Bool = state.withLock { st in
                    if st.cancelled || st.closed {
                        return true
                    }
                    st.receiveContinuation = continuation
                    return false
                }
                if alreadyCancelled {
                    continuation.resume(throwing: TransportError.ioFailed("cancelled"))
                }
            }
        } onCancel: {
            self.cancel()
        }
    }

    func send(_: [UInt8]) async throws {
        let action: (shouldFail: Bool, cancelErr: Bool, shouldBlock: Bool) = state.withLock { st in
            st.sendCount += 1
            let count = st.sendCount
            if st.cancelled || st.closed {
                return (true, false, false)
            }
            if st.failSendAt == count {
                return (true, st.failWithCancellation, false)
            }
            if st.blockSendAt == count {
                return (false, false, true)
            }
            return (false, false, false)
        }
        if action.shouldFail {
            if action.cancelErr {
                cancel()
                throw CancellationError()
            }
            throw TransportError.ioFailed("Socket is not connected")
        }
        if action.shouldBlock {
            try await withCheckedThrowingContinuation { continuation in
                state.withLock { st in
                    st.blockedSendContinuation = continuation
                }
            }
        }
    }

    func close() async {
        let pending = state.withLock { st -> CheckedContinuation<[UInt8]?, any Error>? in
            st.closed = true
            st.cancelled = true
            let cont = st.receiveContinuation
            st.receiveContinuation = nil
            return cont
        }
        pending?.resume(throwing: TransportError.ioFailed("closed"))
    }

    func cancel() {
        let pending = state.withLock { st -> CheckedContinuation<[UInt8]?, any Error>? in
            st.cancelled = true
            let cont = st.receiveContinuation
            st.receiveContinuation = nil
            return cont
        }
        pending?.resume(throwing: TransportError.ioFailed("cancelled"))
    }
}
