//
//  PortableQUICDelivery.swift
//  HTTPQUIC
//
//  What a STREAM or RESET_STREAM frame hands the application, carried out of the connection's lock
//  so the stream's waiting reader is resumed without the lock held.
//

/// Bytes, and possibly the end of the stream, ready for a stream's reader.
public struct PortableQUICDelivery: Sendable {
    /// The stream the bytes belong to.
    public let stream: PortableQUICStream
    /// Whether the frame opened the stream, which the connection then announces.
    public private(set) var isNew: Bool
    /// The bytes now contiguous from the reader's position.
    public private(set) var bytes: [UInt8]
    /// Whether the stream's end was reached.
    public private(set) var fin: Bool
    /// The peer's RESET_STREAM error code when the frame reset the stream instead.
    public let resetCode: UInt64?

    /// Creates a delivery of `bytes`, ending the stream when `fin`.
    public init(stream: PortableQUICStream, isNew: Bool, bytes: [UInt8], fin: Bool) {
        self.stream = stream
        self.isNew = isNew
        self.bytes = bytes
        self.fin = fin
        self.resetCode = nil
    }

    private init(resetting stream: PortableQUICStream, code: UInt64) {
        self.stream = stream
        self.isNew = false
        self.bytes = []
        self.fin = false
        self.resetCode = code
    }

    /// A delivery that ends the stream's reader with the peer's reset `code`.
    public static func reset(_ stream: PortableQUICStream, code: UInt64) -> Self {
        Self(resetting: stream, code: code)
    }

    /// Appends another non-reset delivery for the same stream in place, preserving unique
    /// buffer ownership to avoid O(N^2) copy-on-write reallocations across large packet batches.
    public mutating func coalesce(_ other: Self) {
        if other.isNew { isNew = true }
        if !other.bytes.isEmpty {
            if bytes.isEmpty {
                bytes = other.bytes
            }
            else {
                bytes.append(contentsOf: other.bytes)
            }
        }
        if other.fin { fin = true }
    }

    /// Hands the bytes to the stream's reader, or ends it with the peer's reset.
    public func deliver() {
        if let resetCode {
            stream.failAsReset(errorCode: resetCode)
        }
        else if !bytes.isEmpty || fin {
            stream.deliver(bytes, fin: fin)
        }
    }
}
