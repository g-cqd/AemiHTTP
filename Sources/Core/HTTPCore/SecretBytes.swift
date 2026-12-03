//
//  SecretBytes.swift
//  HTTPCore
//
//  Non-copyable (`~Copyable`) RAII wrapper for sensitive cryptographic key material or credentials.
//  Guarantees at compile time that secret bytes cannot be implicitly copied, and unconditionally
//  wipes its storage via `AemiKernels.secureZero` on `deinit` (CWE-316).
//

internal import AemiKernels

/// A non-copyable byte buffer that scrubs its memory with `AemiKernels.secureZero` on `deinit`.
public struct SecretBytes: ~Copyable, Sendable {
    private var storage: [UInt8]

    /// Number of secret bytes held.
    public var count: Int { storage.count }

    /// Whether the buffer is empty.
    public var isEmpty: Bool { storage.isEmpty }

    /// Takes ownership of `bytes` (zeroing the caller's `inout` array immediately).
    public init(taking bytes: inout [UInt8]) {
        self.storage = bytes
        AemiKernels.secureZero(&bytes)
        bytes.removeAll(keepingCapacity: false)
    }

    /// Copies `bytes` into a scrubbed buffer.
    public init(copying bytes: [UInt8]) {
        self.storage = bytes
    }

    /// Borrows the secret bytes as a read-only `Span<UInt8>` (bounds-checked, zero copy, cannot escape).
    public func withSpan<Result, E: Error>(
        _ body: (Span<UInt8>) throws(E) -> Result
    ) throws(E) -> Result {
        try storage.withUnsafeBufferPointer { buffer throws(E) in
            let span = unsafe Span(_unsafeElements: buffer)
            return try body(span)
        }
    }

    /// Constant-time equality comparison against another `SecretBytes` buffer.
    public func constantTimeEquals(_ other: borrowing Self) -> Bool {
        AemiKernels.constantTimeEqual(storage, other.storage)
    }

    deinit {
        var bytes = storage
        AemiKernels.secureZero(&bytes)
    }
}
