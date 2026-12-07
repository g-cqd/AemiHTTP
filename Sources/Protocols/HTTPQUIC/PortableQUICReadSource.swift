public import Dispatch

//
//  PortableQUICReadSource.swift
//  HTTPQUIC
//
//  The UDP read source of a portable QUIC client connection or server listener, held so either
//  can cancel it from any thread.
//

// SAFETY: the only state is an immutable reference to a dispatch source, and libdispatch makes
// `cancel()` safe to call from any thread and more than once; nothing else is reachable.
/// A Dispatch read source that any thread may cancel.
public final class PortableQUICReadSource: @unchecked Sendable {
    private let source: any DispatchSourceRead

    /// Wraps `source`.
    public init(_ source: any DispatchSourceRead) { self.source = source }

    /// Cancels the source; safe more than once and from any thread.
    public func cancel() { source.cancel() }

    deinit {
        // Cancelled explicitly on close.
    }
}
