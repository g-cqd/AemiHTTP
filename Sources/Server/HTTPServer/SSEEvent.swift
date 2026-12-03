//
//  SSEEvent.swift
//  HTTPServer
//
//  WHATWG HTML §9.2 Server-Sent Events — typed event model and wire serializer. Sanitizes CR/LF
//  inside `event` and `id` fields (preventing SSE frame injection) and splits multi-line `data`
//  into compliant `data: <line>\n` records automatically.
//

internal import HTTPCore

/// One Server-Sent Event frame (WHATWG HTML §9.2.6).
public struct SSEEvent: Sendable, Equatable {
    /// Optional event type (`event: <name>`).
    public var event: String?
    /// Optional event identifier (`id: <value>`) echoed back by clients in `Last-Event-ID`.
    public var id: String?
    /// Optional reconnection delay in milliseconds (`retry: <ms>`).
    public var retryMilliseconds: Int?
    /// Event payload (multi-line strings emit one `data:` line per line).
    public var data: String

    /// Creates an SSE event.
    public init(
        data: String,
        event: String? = nil,
        id: String? = nil,
        retryMilliseconds: Int? = nil
    ) {
        self.event = event
        self.id = id
        self.retryMilliseconds = retryMilliseconds
        self.data = data
    }

    /// Serializes this event to UTF-8 wire bytes terminated by `\n\n`.
    public func serialized() -> [UInt8] {
        var out = ""
        if let event {
            out.append("event: ")
            out.append(Self.stripLineBreaks(event))
            out.append("\n")
        }
        if let id {
            out.append("id: ")
            out.append(Self.stripLineBreaks(id))
            out.append("\n")
        }
        if let retryMilliseconds, retryMilliseconds >= 0 {
            out.append("retry: \(retryMilliseconds)\n")
        }
        let lines = data.split(separator: "\n", omittingEmptySubsequences: false)
        if lines.isEmpty {
            out.append("data: \n")
        }
        else {
            for line in lines {
                let clean = line.hasSuffix("\r") ? line.dropLast() : line
                out.append("data: ")
                out.append(contentsOf: clean)
                out.append("\n")
            }
        }
        out.append("\n")
        return Array(out.utf8)
    }

    /// Serializes an SSE keep-alive comment (`: <text>\n\n`) to keep idle connections alive
    /// through intermediaries without firing client event handlers.
    public static func comment(_ text: String = "keep-alive") -> [UInt8] {
        Array(": \(stripLineBreaks(text))\n\n".utf8)
    }

    /// Builds a streaming `text/event-stream` ``ServerResponse`` (with `Cache-Control: no-cache`
    /// and `X-Accel-Buffering: no`) from an `AsyncSequence` of ``SSEEvent`` values.
    public static func response<S: AsyncSequence & Sendable>(
        from events: S
    ) -> ServerResponse where S.Element == Self {
        var fields = HTTPFields()
        _ = fields.setValue(HTTPMediaType.eventStream.description, for: .contentType)
        _ = fields.setValue("no-cache, no-transform", for: .cacheControl)
        if let accel = HTTPFieldName("x-accel-buffering") {
            _ = fields.setValue("no", for: accel)
        }
        return ServerResponse(
            HTTPResponse(status: .ok, headerFields: fields),
            stream: ResponseStream { writer in
                for try await item in events {
                    try await writer.write(item.serialized())
                }
            }
        )
    }

    private static func stripLineBreaks(_ value: String) -> String {
        String(value.unicodeScalars.filter { $0 != "\n" && $0 != "\r" && $0 != "\0" })
    }
}
