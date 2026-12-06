//
//  H2StreamIteratorBox.swift
//  HTTPClient
//
//  Strictly-Sendable pull-based response chunk channel feeding ``HTTPClientStreamingResponse/next()``
//  from an HTTP/2 or HTTP/3 multiplexed driver without `AsyncIterator` actor-isolation warnings.
//

internal import Synchronization

final class PullChunkChannel: Sendable {
    private struct State {
        var buffer: [[UInt8]] = []
        var offset: Int = 0
        var waiter: CheckedContinuation<[UInt8]?, any Error>?
        var finished = false
        var terminalError: (any Error)?
    }

    private let state = Mutex(State())

    var isComplete: Bool {
        state.withLock { $0.finished && $0.offset >= $0.buffer.count }
    }

    func push(_ chunk: [UInt8]) {
        guard !chunk.isEmpty else {
            return
        }
        let waiter: CheckedContinuation<[UInt8]?, any Error>? = state.withLock { s in
            guard !s.finished else {
                return nil
            }
            if let w = s.waiter {
                s.waiter = nil
                return w
            }
            s.buffer.append(chunk)
            return nil
        }
        waiter?.resume(returning: chunk)
    }

    func finish(throwing error: (any Error)? = nil) {
        let waiter: CheckedContinuation<[UInt8]?, any Error>? = state.withLock { s in
            guard !s.finished else {
                return nil
            }
            s.finished = true
            s.terminalError = error
            let w = s.waiter
            s.waiter = nil
            return w
        }
        if let error {
            waiter?.resume(throwing: error)
        }
        else {
            waiter?.resume(returning: nil)
        }
    }

    // swiftlint:disable:next cyclomatic_complexity
    func next() async throws -> [UInt8]? {
        enum Immediate {
            case chunk([UInt8])
            case eof
            case fail(any Error)
            case suspend
        }
        let immediate: Immediate = state.withLock { s in
            if s.offset < s.buffer.count {
                let c = s.buffer[s.offset]
                s.offset += 1
                if s.offset > 32, s.offset * 2 > s.buffer.count {
                    s.buffer.removeFirst(s.offset)
                    s.offset = 0
                }
                return .chunk(c)
            }
            if s.finished {
                if let err = s.terminalError {
                    return .fail(err)
                }
                return .eof
            }
            return .suspend
        }
        switch immediate {
            case .chunk(let c):
                return c
            case .eof:
                return nil
            case .fail(let err):
                throw err
            case .suspend:
                return try await withCheckedThrowingContinuation { cont in
                    enum Fast {
                        case chunk([UInt8])
                        case eof
                        case fail(any Error)
                        case parked
                    }
                    let fast: Fast = state.withLock { s in
                        if s.offset < s.buffer.count {
                            let c = s.buffer[s.offset]
                            s.offset += 1
                            return .chunk(c)
                        }
                        if s.finished {
                            if let err = s.terminalError {
                                return .fail(err)
                            }
                            return .eof
                        }
                        s.waiter = cont
                        return .parked
                    }
                    switch fast {
                        case .chunk(let c):
                            cont.resume(returning: c)
                        case .eof:
                            cont.resume(returning: nil)
                        case .fail(let err):
                            cont.resume(throwing: err)
                        case .parked:
                            break
                    }
                }
        }
    }

    deinit {
        // Cleanup is driven explicitly by close/shutdown.
    }
}
