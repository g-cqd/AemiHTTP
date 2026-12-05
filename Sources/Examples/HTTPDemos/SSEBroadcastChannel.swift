//
//  SSEBroadcastChannel.swift
//  HTTPDemos
//
//  Bounded, backpressure-aware Server-Sent Events broadcast channel (`Mutex`-guarded subscriber
//  table + bounded per-subscriber `AsyncStream` buffers + bounded replay ring for `Last-Event-ID`).
//  Zero unbounded growth: slow subscribers drop oldest buffered events cleanly instead of OOMing.
//

public import HTTPServer
internal import Synchronization

/// Bounded topic-wide SSE broadcaster with `Last-Event-ID` replay support.
public final class SSEBroadcastChannel: Sendable {
    private struct State {
        var nextSubscriberID: UInt64 = 1
        var nextEventID: UInt64 = 1
        var subscribers: [UInt64: AsyncStream<SSEEvent>.Continuation] = [:]
        var history: [(id: UInt64, event: SSEEvent)] = []
    }

    private let maxSubscribers: Int
    private let maxHistory: Int
    private let perSubscriberBuffer: Int
    private let state = Mutex<State>(State())

    /// Creates a bounded SSE broadcaster.
    public init(
        maxSubscribers: Int = 4_096,
        maxHistory: Int = 64,
        perSubscriberBuffer: Int = 32
    ) {
        self.maxSubscribers = max(1, maxSubscribers)
        self.maxHistory = max(0, maxHistory)
        self.perSubscriberBuffer = max(1, perSubscriberBuffer)
    }

    deinit {
        finishAll()
    }

    /// Number of currently connected SSE subscribers.
    public var subscriberCount: Int {
        state.withLock(\.subscribers.count)
    }

    /// Publishes `data` under `eventName` to every subscriber and appends it to the replay ring.
    @discardableResult
    public func publish(event eventName: String = "message", data: String) -> SSEEvent {
        let (event, targets) = state.withLock {
            state -> (SSEEvent, [AsyncStream<SSEEvent>.Continuation]) in
            let id = state.nextEventID
            state.nextEventID &+= 1
            let event = SSEEvent(data: data, event: eventName, id: String(id))
            if maxHistory > 0 {
                state.history.append((id: id, event: event))
                if state.history.count > maxHistory {
                    state.history.removeFirst(state.history.count - maxHistory)
                }
            }
            return (event, Array(state.subscribers.values))
        }
        for continuation in targets {
            continuation.yield(event)
        }
        return event
    }

    /// Registers a subscriber stream, replaying any buffered events strictly newer than `lastEventID`.
    ///
    /// Returns `nil` when the bounded `maxSubscribers` ceiling is reached (CWE-400).
    public func subscribe(lastEventID: String? = nil) -> AsyncStream<SSEEvent>? {
        let resumeAfter = lastEventID.flatMap(UInt64.init)
        let (stream, continuation) = AsyncStream.makeStream(
            of: SSEEvent.self,
            bufferingPolicy: .bufferingNewest(perSubscriberBuffer)
        )
        let registration = state.withLock { state -> (UInt64, [SSEEvent])? in
            guard state.subscribers.count < maxSubscribers else {
                return nil
            }
            let subID = state.nextSubscriberID
            state.nextSubscriberID &+= 1
            state.subscribers[subID] = continuation
            let replay: [SSEEvent]
            if let resumeAfter {
                replay = state.history.compactMap { $0.id > resumeAfter ? $0.event : nil }
            }
            else {
                replay = []
            }
            return (subID, replay)
        }
        guard let (subscriberID, replay) = registration else {
            continuation.finish()
            return nil
        }
        for event in replay {
            continuation.yield(event)
        }
        continuation.onTermination = { [weak self] _ in
            self?.unsubscribe(subscriberID)
        }
        return stream
    }

    /// Terminates every active subscriber stream (used on graceful shutdown).
    public func finishAll() {
        let targets = state.withLock { state -> [AsyncStream<SSEEvent>.Continuation] in
            let list = Array(state.subscribers.values)
            state.subscribers.removeAll()
            return list
        }
        for continuation in targets {
            continuation.finish()
        }
    }

    private func unsubscribe(_ id: UInt64) {
        _ = state.withLock { $0.subscribers.removeValue(forKey: id) }
    }
}
