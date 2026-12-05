//
//  HTTP2WakeupSink.swift
//  HTTPServer
//
//  Sink protocol shared by ``HTTP2WakeupMailbox`` (production batched consumer) and
//  `AsyncStream<HTTP2Wakeup>.Continuation` (unit tests driving `applyHTTP2Wakeup` directly).
//

/// Producer-side handle for submitting an ``HTTP2Wakeup`` to the HTTP/2 connection consumer.
protocol HTTP2WakeupSink: Sendable {
    /// Enqueues `wakeup` for the single sequential consumer.
    func enqueue(_ wakeup: HTTP2Wakeup)
}

extension AsyncStream<HTTP2Wakeup>.Continuation: HTTP2WakeupSink {
    func enqueue(_ wakeup: HTTP2Wakeup) {
        yield(wakeup)
    }
}
