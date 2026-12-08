//
//  WritableReadiness.swift
//  HTTPTransport
//
//  The one capability ``SendPump`` needs from a readiness backbone's event loop.
//

/// An event loop that can wake a handler once a descriptor becomes writable.
protocol WritableReadiness: Sendable {
    /// Registers one-shot writability interest; `false` when the registration is refused.
    func waitWritable(_ fd: Int32, _ handler: @escaping @Sendable () -> Void) -> Bool
}
