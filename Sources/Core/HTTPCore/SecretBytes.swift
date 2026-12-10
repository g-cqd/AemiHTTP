//
//  SecretBytes.swift
//  HTTPCore
//
//  Non-copyable (`~Copyable`) RAII wrapper for sensitive cryptographic key material or credentials.
//  Backed directly by `AemiKernels.SecretBuffer` (raw heap allocation immune to Swift Array
//  Copy-on-Write, `mlock`-pinned when permitted, unconditionally scrubbed via `AemiKernels.secureZero`
//  on `deinit`, CWE-316).
//

internal import AemiKernels

/// A non-copyable byte buffer that pins & scrubs its memory via `AemiKernels.SecretBuffer` on `deinit`.
public struct SecretBytes: ~Copyable, Sendable {
    private var buffer: SecretBuffer

    /// Number of secret bytes held.
    public var count: Int { buffer.count }

    /// Whether the buffer is empty.
    public var isEmpty: Bool { buffer.isEmpty }

    /// Redacted textual description (never exposes secret bytes).
    public var description: String { buffer.description }

    /// Takes ownership of `bytes` (copies into locked storage and zeroes & empties `bytes` immediately).
    public init(taking bytes: inout [UInt8]) {
        self.buffer = SecretBuffer(taking: &bytes)
    }

    /// Copies `bytes` into a locked, scrubbed buffer.
    public init(copying bytes: [UInt8]) {
        self.buffer = SecretBuffer(copying: bytes)
    }

    /// Borrows the secret bytes as a read-only `Span<UInt8>` (bounds-checked, zero copy, cannot escape).
    public func withSpan<Result, E: Error>(
        _ body: (Span<UInt8>) throws(E) -> Result
    ) throws(E) -> Result {
        try buffer.withSpan(body)
    }

    /// Constant-time equality comparison against another `SecretBytes` buffer.
    public func constantTimeEquals(_ other: borrowing Self) -> Bool {
        buffer.constantTimeEquals(other.buffer)
    }
}
