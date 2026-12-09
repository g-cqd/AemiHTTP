//
//  HTTPClientOpenResponseBody.swift
//  HTTPClient
//
//  `AsyncSequence` view over the body chunks of an ``HTTPClientOpenResponse``.
//

/// An `AsyncSequence` over the body chunks of an ``HTTPClientOpenResponse``.
public struct HTTPClientOpenResponseBody: AsyncSequence, Sendable {
    /// Each yielded element is a raw body chunk.
    public typealias Element = [UInt8]

    private let response: HTTPClientOpenResponse

    init(response: HTTPClientOpenResponse) {
        self.response = response
    }

    /// An iterator pulling chunks from the enclosing ``HTTPClientOpenResponse``.
    public struct AsyncIterator: AsyncIteratorProtocol {
        private let response: HTTPClientOpenResponse

        init(response: HTTPClientOpenResponse) {
            self.response = response
        }

        /// Returns the next body chunk, or `nil` at EOF.
        public mutating func next() async throws -> [UInt8]? {
            try await response.next()
        }
    }

    /// Creates an iterator over the remaining body chunks.
    public func makeAsyncIterator() -> AsyncIterator {
        AsyncIterator(response: response)
    }
}
