//
//  SyncResponseHead.swift
//  HTTPServer
//
//  Response head returned by ``SyncHTTPResponder`` alongside bytes written into the server's reusable buffer.
//

public import HTTPCore

/// A response head whose body has already been appended into the server's reusable byte buffer.
///
/// Returned by ``SyncHTTPResponder/respondSync(to:body:context:into:)`` so callers write response
/// payloads directly into `bodyBuffer` with zero per-request heap allocation.
public struct SyncResponseHead: Sendable {
    /// The response status and header fields.
    public var head: HTTPResponse

    /// Optional `1xx` informational responses emitted ahead of `head` on HTTP/1.1+.
    public var informational: [HTTPResponse]

    /// Creates a synchronous response head.
    public init(_ head: HTTPResponse, informational: [HTTPResponse] = []) {
        self.head = head
        self.informational = informational
    }
}
