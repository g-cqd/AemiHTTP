/// Outbound streaming HTTP transport seam.
public protocol StreamingHTTPTransport: Sendable {
    /// Sends `request` and returns its streaming response.
    func send(_ request: StreamingHTTPRequest) async throws -> StreamingHTTPResponse
}
