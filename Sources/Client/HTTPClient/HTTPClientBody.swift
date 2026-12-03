//
//  HTTPClientBody.swift
//  HTTPClient
//
//  The outbound body of an ``HTTPClient`` request: empty, buffered bytes, or an incremental
//  pull-stream (known `Content-Length` or `Transfer-Encoding: chunked`) so large uploads and
//  reverse-proxy pass-throughs never buffer the whole payload in RAM.
//

/// The body of an outbound ``HTTPClient`` request.
public enum HTTPClientBody: Sendable {
    /// No request body.
    case empty
    /// A buffered byte array sent with an exact `Content-Length`.
    case bytes([UInt8])
    /// An incremental chunk stream.
    ///
    /// When `contentLength` is non-nil, the client sends `Content-Length: <n>` and verifies that
    /// the stream produces exactly `n` octets; when `nil`, the client frames the upload with
    /// `Transfer-Encoding: chunked` (RFC 9112 §7.1).
    case stream(
        contentLength: Int? = nil,
        _ stream: AsyncThrowingStream<[UInt8], any Error>
    )
}
