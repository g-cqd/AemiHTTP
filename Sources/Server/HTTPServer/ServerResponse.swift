//
//  ServerResponse.swift
//  HTTPServer
//
//  What a responder returns: the status/header message (RFC 9110 §3) and its body — either buffered
//  bytes (the common case) or an incremental ``ResponseStream`` the engine pumps to the wire. The
//  buffered `body` stays a plain `[UInt8]` so existing middleware and handlers are unchanged; `stream`
//  is opt-in and, when set, the engine streams it and ignores `body`.
//

public import HTTPCore

/// A response to send back: the status/header message (RFC 9110 §3) and a buffered or streamed body.
public struct ServerResponse: Sendable, Equatable {
    /// The response head (status + header fields).
    public var head: HTTPResponse

    /// The buffered response body (ignored when ``stream`` is set).
    public var body: [UInt8]

    /// An incremental body producer; when set, the engine streams it and ignores ``body``.
    public var stream: ResponseStream?

    /// Optional `1xx` informational responses (for example, `103 Early Hints`, RFC 8297) emitted
    /// ahead of the final response on HTTP/1.1, HTTP/2, and HTTP/3 (skipped on HTTP/1.0 per RFC 9110 §15.2).
    public var informational: [HTTPResponse]

    /// Creates a response from a head, optional buffered body, and optional `1xx` informational blocks.
    public init(
        _ head: HTTPResponse,
        body: [UInt8] = [],
        informational: [HTTPResponse] = []
    ) {
        self.head = head
        self.body = body
        self.stream = nil
        self.informational = informational
    }

    /// Creates a streaming response: the engine pumps `stream` to the wire (HTTP/1.1 frames it chunked).
    public init(
        _ head: HTTPResponse,
        stream: ResponseStream,
        informational: [HTTPResponse] = []
    ) {
        self.head = head
        self.body = []
        self.stream = stream
        self.informational = informational
    }

    /// Returns a copy of this response carrying a `103 Early Hints` informational block (RFC 8297)
    /// containing one `Link` header per entry in `links`.
    public func withEarlyHints(links: [String]) -> Self {
        guard !links.isEmpty else {
            return self
        }
        var fields = HTTPFields()
        for link in links {
            _ = fields.append(link, for: .link)
        }
        var copy = self
        copy.informational.append(HTTPResponse(status: .earlyHints, headerFields: fields))
        return copy
    }

    /// Compares buffered responses by head, body, and informational blocks; a streamed body is an
    /// opaque producer, so any response carrying one compares unequal.
    public static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.head == rhs.head && lhs.body == rhs.body && lhs.informational == rhs.informational
            && lhs.stream == nil && rhs.stream == nil
    }
}
