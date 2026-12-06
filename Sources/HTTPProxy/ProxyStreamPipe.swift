internal import Synchronization

/// Bounded byte-watermarked single-producer / single-consumer chunk pipe backing
/// ``ReverseProxyResponder`` streaming pass-through (prevents CWE-400 unbounded buffering when an
/// upstream produces faster than the downstream client drains).
final class ProxyStreamPipe: Sendable {
    private struct State {
        var queue: [[UInt8]] = []
        var queuedBytes = 0
        var finished = false
        var abandoned = false
        var error: (any Error)?
        var producerWaiter: CheckedContinuation<Bool, Never>?
        var consumerWaiter: CheckedContinuation<[UInt8]?, any Error>?
    }

    private let highWatermark: Int
    private let lowWatermark: Int
    private let state = Mutex(State())

    init(highWatermark: Int, lowWatermark: Int) {
        self.highWatermark = max(1, highWatermark)
        self.lowWatermark = min(max(0, lowWatermark), self.highWatermark - 1)
    }

    deinit {
        // No unmanaged resources to release.
    }

    func send(_ chunk: [UInt8]) async -> Bool {
        while true {
            enum Action {
                case accepted(CheckedContinuation<[UInt8]?, any Error>?)
                case park
                case rejected
            }
            let action: Action = state.withLock { st in
                if st.abandoned || st.finished || Task.isCancelled {
                    return .rejected
                }
                if let consumer = st.consumerWaiter {
                    st.consumerWaiter = nil
                    return .accepted(consumer)
                }
                if st.queuedBytes >= highWatermark {
                    return .park
                }
                st.queue.append(chunk)
                st.queuedBytes += chunk.count
                return .accepted(nil)
            }
            switch action {
                case .accepted(let consumer):
                    consumer?.resume(returning: chunk)
                    return true
                case .rejected:
                    return false
                case .park:
                    let canContinue = await withTaskCancellationHandler {
                        await withCheckedContinuation {
                            (cont: CheckedContinuation<Bool, Never>) in
                            let immediate: Bool? = state.withLock { st in
                                if st.abandoned || st.finished || Task.isCancelled {
                                    return false
                                }
                                if st.queuedBytes < highWatermark || st.consumerWaiter != nil {
                                    return true
                                }
                                st.producerWaiter = cont
                                return nil
                            }
                            if let immediate { cont.resume(returning: immediate) }
                        }
                    } onCancel: {
                        let waiter = state.withLock { st -> CheckedContinuation<Bool, Never>? in
                            let w = st.producerWaiter
                            st.producerWaiter = nil
                            return w
                        }
                        waiter?.resume(returning: false)
                    }
                    if !canContinue {
                        return false
                    }
            }
        }
    }

    // swiftlint:disable:next cyclomatic_complexity
    func next() async throws -> [UInt8]? {
        enum Immediate {
            case chunk([UInt8], CheckedContinuation<Bool, Never>?)
            case eof
            case fail(any Error)
            case park
        }
        let imm: Immediate = state.withLock { st in
            if !st.queue.isEmpty {
                let item = st.queue.removeFirst()
                st.queuedBytes -= item.count
                var wakeProducer: CheckedContinuation<Bool, Never>?
                if st.queuedBytes <= lowWatermark, let pw = st.producerWaiter {
                    st.producerWaiter = nil
                    wakeProducer = pw
                }
                return .chunk(item, wakeProducer)
            }
            if st.finished {
                if let err = st.error {
                    return .fail(err)
                }
                return .eof
            }
            if st.abandoned {
                return .eof
            }
            return .park
        }
        switch imm {
            case .chunk(let data, let producer):
                producer?.resume(returning: true)
                return data
            case .eof:
                return nil
            case .fail(let err):
                throw err
            case .park:
                // swiftlint:disable:next closure_body_length
                return try await withTaskCancellationHandler {
                    try await withCheckedThrowingContinuation { cont in
                        enum ParkAction {
                            case deliver([UInt8], CheckedContinuation<Bool, Never>?)
                            case eof
                            case fail(any Error)
                            case wait
                        }
                        let act: ParkAction = state.withLock { st in
                            if !st.queue.isEmpty {
                                let item = st.queue.removeFirst()
                                st.queuedBytes -= item.count
                                var wakeProducer: CheckedContinuation<Bool, Never>?
                                if st.queuedBytes <= lowWatermark, let pw = st.producerWaiter {
                                    st.producerWaiter = nil
                                    wakeProducer = pw
                                }
                                return .deliver(item, wakeProducer)
                            }
                            if st.finished {
                                if let err = st.error {
                                    return .fail(err)
                                }
                                return .eof
                            }
                            if st.abandoned || Task.isCancelled {
                                return .fail(CancellationError())
                            }
                            st.consumerWaiter = cont
                            return .wait
                        }
                        switch act {
                            case .deliver(let item, let producer):
                                producer?.resume(returning: true)
                                cont.resume(returning: item)
                            case .eof:
                                cont.resume(returning: nil)
                            case .fail(let err):
                                cont.resume(throwing: err)
                            case .wait:
                                break
                        }
                    }
                } onCancel: {
                    let waiter = state.withLock {
                        st -> CheckedContinuation<[UInt8]?, any Error>? in
                        let w = st.consumerWaiter
                        st.consumerWaiter = nil
                        return w
                    }
                    waiter?.resume(throwing: CancellationError())
                }
        }
    }

    func finish(error: (any Error)?) {
        let (consumer, producer) = state.withLock {
            st -> (
                CheckedContinuation<[UInt8]?, any Error>?, CheckedContinuation<Bool, Never>?
            ) in
            guard !st.finished else {
                return (nil, nil)
            }
            st.finished = true
            if st.error == nil { st.error = error }
            let cw = st.consumerWaiter
            st.consumerWaiter = nil
            let pw = st.producerWaiter
            st.producerWaiter = nil
            return (cw, pw)
        }
        if let err = error {
            consumer?.resume(throwing: err)
        }
        else {
            consumer?.resume(returning: nil)
        }
        producer?.resume(returning: false)
    }

    func abandon() {
        let (consumer, producer) = state.withLock {
            st -> (
                CheckedContinuation<[UInt8]?, any Error>?, CheckedContinuation<Bool, Never>?
            ) in
            st.abandoned = true
            st.queue.removeAll()
            st.queuedBytes = 0
            let cw = st.consumerWaiter
            st.consumerWaiter = nil
            let pw = st.producerWaiter
            st.producerWaiter = nil
            return (cw, pw)
        }
        consumer?.resume(returning: nil)
        producer?.resume(returning: false)
    }
}
