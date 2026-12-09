internal import Synchronization

//
//  PortableQUICDatagramQueue.swift
//  HTTPClient
//
//  Bounded, O(1) coalescing queue between the UDP DispatchSource reader and the QUIC receive loop.
//  Replacing `AsyncStream` eliminates per-event task cancellation / `removeFirst` overhead and
//  naturally merges datagrams that arrive while the previous batch is being decrypted and applied.
//

/// Bounded coalescing queue of inbound UDP datagrams.
final class PortableQUICDatagramQueue: Sendable {
    private struct State {
        var pending: [[UInt8]] = []
        var head = 0
        var waiter: CheckedContinuation<[[UInt8]]?, Never>?
        var finished = false
    }

    private let maxBuffered: Int
    private let maxBatchSize: Int
    private let state = Mutex(State())

    init(maxBuffered: Int = 4_096, maxBatchSize: Int = 64) {
        self.maxBuffered = maxBuffered
        self.maxBatchSize = maxBatchSize
    }

    deinit {
        // Any parked waiter was resumed by `finish()`.
    }

    /// Appends a batch of datagrams, dropping the oldest if the buffer exceeds `maxBuffered`.
    func enqueue(_ batch: [[UInt8]]) {
        guard !batch.isEmpty else {
            return
        }
        let waiter: CheckedContinuation<[[UInt8]]?, Never>? = state.withLock { st in
            guard !st.finished else {
                return nil
            }
            if let w = st.waiter {
                st.waiter = nil
                return w
            }
            if st.head == st.pending.count {
                st.pending = batch
                st.head = 0
            }
            else {
                st.pending.append(contentsOf: batch)
                let buffered = st.pending.count - st.head
                if buffered > maxBuffered {
                    st.head += buffered - maxBuffered
                    if st.head > maxBuffered {
                        st.pending = Array(st.pending[st.head...])
                        st.head = 0
                    }
                }
            }
            return nil
        }
        waiter?.resume(returning: batch)
    }

    /// Marks the queue finished and wakes any parked consumer with `nil`.
    func finish() {
        let waiter: CheckedContinuation<[[UInt8]]?, Never>? = state.withLock { st in
            guard !st.finished else {
                return nil
            }
            st.finished = true
            let w = st.waiter
            st.waiter = nil
            return w
        }
        waiter?.resume(returning: nil)
    }

    /// Returns up to `maxBatchSize` buffered datagrams in O(1), or awaits the next batch (`nil` on EOF).
    func nextBatch() async -> [[UInt8]]? {
        await withCheckedContinuation { cont in
            enum Immediate {
                case batch([[UInt8]])
                case eof
                case park
            }
            let imm: Immediate = state.withLock { st in
                let available = st.pending.count - st.head
                if available > 0 {
                    if st.head == 0, available <= maxBatchSize {
                        var out: [[UInt8]] = []
                        swap(&out, &st.pending)
                        return .batch(out)
                    }
                    let take = min(available, maxBatchSize)
                    let out = Array(st.pending[st.head ..< (st.head + take)])
                    st.head += take
                    if st.head == st.pending.count {
                        st.pending.removeAll(keepingCapacity: true)
                        st.head = 0
                    }
                    else if st.head >= 256, st.head * 2 >= st.pending.count {
                        st.pending = Array(st.pending[st.head...])
                        st.head = 0
                    }
                    return .batch(out)
                }
                if st.finished {
                    return .eof
                }
                st.waiter = cont
                return .park
            }
            switch imm {
                case .batch(let b):
                    cont.resume(returning: b)
                case .eof:
                    cont.resume(returning: nil)
                case .park:
                    break
            }
        }
    }
}
