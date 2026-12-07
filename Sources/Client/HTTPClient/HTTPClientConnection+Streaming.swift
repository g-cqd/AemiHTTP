//
//  HTTPClientConnection+Streaming.swift
//  HTTPClient
//
//  RFC 9112 §6 / §7.1 — incremental request uploads (known Content-Length or Transfer-Encoding:
//  chunked, plus Expect: 100-continue) and incremental response-body reading (Content-Length,
//  chunked, or close-delimited) without buffering whole payloads in memory.
//

internal import HTTP1
internal import HTTPCore

extension HTTPClientConnection {
    /// Framing mode of an active incremental response-body read.
    enum BodyReadMode: Sendable {
        case done
        case contentLength(remaining: Int)
        case chunked(ChunkedBodyDecoder.State)
        case untilEOF
    }

    /// Tracks incremental body reading across successive `pullBodyChunk` calls on one connection.
    struct BodyReaderState: Sendable {
        var mode: BodyReadMode
        var bytesRead = 0
        let maxBodyBytes: Int

        var isComplete: Bool {
            if case .done = mode {
                return true
            }
            return false
        }
    }

    /// Sends `headBytes` and streams `body` onto the wire, then reads and returns the response head
    /// plus an initialized ``BodyReaderState`` ready for incremental chunk reads.
    func startStreamingExchange(
        headBytes: [UInt8],
        body: HTTPClientBody,
        method: HTTPMethod,
        expectContinue: Bool,
        limits: HTTPLimits,
        idleTimeout: Duration? = nil
    ) async throws -> (head: ResponseHead, reader: BodyReaderState) {
        // Each head is awaited under the idle timeout: the server has the request and owes a reply.
        let nextHead = { @Sendable in
            try await withIdleDeadline(idleTimeout) {
                try await self.readHead(method: method, limits: limits)
            }
        }
        try await write(headBytes)
        if expectContinue {
            let (firstHead, headLength) = try await nextHead()
            consume(headLength)
            if firstHead.response.status.code != 100 {
                isReusable = false
                let reader = try makeBodyReader(firstHead.framing, limits: limits)
                return (firstHead, reader)
            }
        }
        try await writeBody(body)
        while true {
            let (head, headLength) = try await nextHead()
            consume(headLength)
            let code = head.response.status.code
            if code == 101 {
                isReusable = false
                completedExchanges += 1
                return (head, BodyReaderState(mode: .done, maxBodyBytes: limits.maxBodySize))
            }
            if (100 ..< 200).contains(code) {
                continue
            }
            if !Self.keepsAlive(head) {
                isReusable = false
            }
            let reader = try makeBodyReader(head.framing, limits: limits)
            if reader.isComplete {
                completedExchanges += 1
            }
            return (head, reader)
        }
    }

    /// Pulls the next decoded body chunk for an active streaming response, updating `reader`.
    ///
    /// Returns `nil` when the response body reaches EOF (and increments `completedExchanges`).
    func pullBodyChunk(_ reader: inout BodyReaderState, limits: HTTPLimits) async throws -> [UInt8]?
    {
        switch reader.mode {
            case .done:
                return nil
            case .contentLength(let remaining):
                return try await pullContentLengthChunk(remaining: remaining, reader: &reader)
            case .chunked(let state):
                return try await pullChunkedBodyChunk(state: state, reader: &reader, limits: limits)
            case .untilEOF:
                return try await pullUntilEOFChunk(reader: &reader)
        }
    }

    private func pullContentLengthChunk(
        remaining: Int, reader: inout BodyReaderState
    ) async throws -> [UInt8]? {
        if remaining == 0 {
            reader.mode = .done
            completedExchanges += 1
            return nil
        }
        if plaintext.isEmpty {
            guard try await readMore() else {
                throw HTTPClientError.connectionClosed
            }
        }
        let take = min(remaining, plaintext.count)
        let chunk = Array(plaintext[..<take])
        consume(take)
        let left = remaining - take
        reader.bytesRead += take
        if left == 0 {
            reader.mode = .done
            completedExchanges += 1
        }
        else {
            reader.mode = .contentLength(remaining: left)
        }
        return chunk
    }

    private func pullChunkedBodyChunk(
        state initial: ChunkedBodyDecoder.State,
        reader: inout BodyReaderState,
        limits: HTTPLimits
    ) async throws -> [UInt8]? {
        var state = initial
        var chunk: [UInt8] = []
        while chunk.isEmpty {
            let consumed = try Self.decodeChunks(
                plaintext,
                state: &state,
                into: &chunk,
                limits: limits
            )
            consume(consumed)
            if state.isComplete {
                reader.mode = .done
                completedExchanges += 1
                return chunk.isEmpty ? nil : chunk
            }
            if !chunk.isEmpty {
                reader.bytesRead += chunk.count
                reader.mode = .chunked(state)
                return chunk
            }
            guard try await readMore() else {
                throw HTTPClientError.connectionClosed
            }
        }
        reader.bytesRead += chunk.count
        reader.mode = .chunked(state)
        return chunk
    }

    private func pullUntilEOFChunk(reader: inout BodyReaderState) async throws -> [UInt8]? {
        if plaintext.isEmpty {
            guard try await readMore() else {
                isReusable = false
                reader.mode = .done
                completedExchanges += 1
                return nil
            }
        }
        guard reader.bytesRead <= reader.maxBodyBytes - plaintext.count else {
            isReusable = false
            throw HTTPClientError.responseTooLarge(limit: reader.maxBodyBytes)
        }
        let chunk = plaintext
        consume(plaintext.count)
        reader.bytesRead += chunk.count
        return chunk
    }

    private func makeBodyReader(
        _ framing: ResponseBodyFraming, limits: HTTPLimits
    ) throws -> BodyReaderState {
        switch framing {
            case .none:
                return BodyReaderState(mode: .done, maxBodyBytes: limits.maxBodySize)
            case .contentLength(let length):
                guard length <= limits.maxBodySize else {
                    isReusable = false
                    throw HTTPClientError.responseTooLarge(limit: limits.maxBodySize)
                }
                return BodyReaderState(
                    mode: length == 0 ? .done : .contentLength(remaining: length),
                    maxBodyBytes: limits.maxBodySize
                )
            case .chunked:
                return BodyReaderState(
                    mode: .chunked(ChunkedBodyDecoder.State()),
                    maxBodyBytes: limits.maxBodySize
                )
            case .untilEOF:
                isReusable = false
                return BodyReaderState(mode: .untilEOF, maxBodyBytes: limits.maxBodySize)
        }
    }

    private func writeBody(_ body: HTTPClientBody) async throws {
        switch body {
            case .empty:
                return
            case .bytes(let data):
                if !data.isEmpty {
                    try await write(data)
                }
            case .stream(let expectedLength, let stream):
                if let expectedLength {
                    try await writeKnownLengthStream(stream, expectedLength: expectedLength)
                }
                else {
                    try await writeChunkedStream(stream)
                }
        }
    }

    private func writeKnownLengthStream(
        _ stream: AsyncThrowingStream<[UInt8], any Error>, expectedLength: Int
    ) async throws {
        var sent = 0
        for try await chunk in stream where !chunk.isEmpty {
            sent += chunk.count
            guard sent <= expectedLength else {
                isReusable = false
                throw HTTPClientError.invalidRequest(
                    "streamed body exceeded declared Content-Length"
                )
            }
            try await write(chunk)
        }
        guard sent == expectedLength else {
            isReusable = false
            throw HTTPClientError.invalidRequest(
                "streamed body ended short of declared Content-Length"
            )
        }
    }

    private func writeChunkedStream(
        _ stream: AsyncThrowingStream<[UInt8], any Error>
    ) async throws {
        let crlf: [UInt8] = [0x0D, 0x0A]
        for try await chunk in stream where !chunk.isEmpty {
            var frame: [UInt8] = []
            frame.reserveCapacity(chunk.count + 20)
            frame.append(contentsOf: String(chunk.count, radix: 16).utf8)
            frame.append(contentsOf: crlf)
            frame.append(contentsOf: chunk)
            frame.append(contentsOf: crlf)
            try await write(frame)
        }
        try await write([0x30, 0x0D, 0x0A, 0x0D, 0x0A])  // "0\r\n\r\n"
    }
}
