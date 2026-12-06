/// Inbound HTTP response whose body streams as byte chunks.
public struct StreamingHTTPResponse: Sendable {
    /// HTTP status code.
    public let status: Int
    /// Lowercased header map.
    public let headers: [String: String]
    /// Body byte-chunk stream.
    public let body: AsyncThrowingStream<[UInt8], any Error>

    /// Creates a streaming HTTP response.
    public init(
        status: Int,
        headers: [String: String] = [:],
        body: AsyncThrowingStream<[UInt8], any Error>
    ) {
        self.status = status
        self.headers = headers
        self.body = body
    }

    /// Collects the entire body up to `limit` bytes.
    public func collect(limit: Int = 1 << 20) async throws -> [UInt8] {
        var bytes: [UInt8] = []
        for try await chunk in body {
            bytes += chunk
            guard bytes.count <= limit else {
                throw StreamingHTTPTransportError.bodyTooLarge(limit: limit)
            }
        }
        return bytes
    }
}
