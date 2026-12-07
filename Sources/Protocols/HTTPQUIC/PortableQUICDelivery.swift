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
    public let isNew: Bool
    /// The bytes now contiguous from the reader's position.
    public let bytes: [UInt8]
    /// Whether the stream's end was reached.
    public let fin: Bool
    /// The peer's RESET_STREAM error code when the frame reset the stream instead.
    public var resetCode: UInt64?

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
