internal import Dispatch

final class PortableQUICClientReadSource: @unchecked Sendable {
    private let source: any DispatchSourceRead

    init(_ source: any DispatchSourceRead) { self.source = source }
    func cancel() { source.cancel() }
    deinit {
        // Cancelled explicitly on close.
    }
}
