internal import Dispatch

// SAFETY: the only state is an immutable reference to a dispatch source, and libdispatch makes
// `cancel()` safe to call from any thread and more than once; nothing else is reachable.
final class PortableQUICClientReadSource: @unchecked Sendable {
    private let source: any DispatchSourceRead

    init(_ source: any DispatchSourceRead) { self.source = source }
    func cancel() { source.cancel() }
    deinit {
        // Cancelled explicitly on close.
    }
}
