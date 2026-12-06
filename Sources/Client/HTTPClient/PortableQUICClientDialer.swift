internal import AemiRuntime
internal import HTTPCore
public import HTTPTLS
public import HTTPTransport

/// Portable POSIX UDP + `HTTPTLS` + `HTTPQUIC` outbound QUIC v1 client dialer (works on Linux & macOS).
public struct PortableQUICClientDialer: QUICClientDialer {
    /// Custom TLS trust anchors; `nil` uses the system root bundle.
    public let trustAnchors: TLSTrustAnchors?
    /// Maximum duration allowed for the QUIC/TLS 1.3 handshake.
    public let handshakeTimeout: Duration
    /// Optional post-DNS IP address filter enforced before UDP `connect(2)` (SSRF guard).
    public let addressFilter: (@Sendable (IPAddress) -> Bool)?

    private static let dialOffloadPool = BlockingOffloadPool(width: 4, maxDepth: 256)

    /// Creates a portable QUIC v1 client dialer.
    public init(
        trustAnchors: TLSTrustAnchors? = nil,
        handshakeTimeout: Duration = .seconds(10),
        addressFilter: (@Sendable (IPAddress) -> Bool)? = nil
    ) {
        self.trustAnchors = trustAnchors
        self.handshakeTimeout = handshakeTimeout
        self.addressFilter = addressFilter
    }

    /// Dials `host:port` over UDP and completes a QUIC v1 / TLS 1.3 handshake.
    public func connect(
        host: String,
        port: UInt16,
        alpnProtocols: [String] = ["h3"]
    ) async throws -> any QUICConnection {
        let anchors = trustAnchors ?? TLSTrustAnchors.systemBundle()
        guard let anchors else {
            throw TransportError.tlsConfigurationFailed(
                "no system trust anchors available for QUIC client"
            )
        }
        let filter = addressFilter
        let fd: Int32 = try await Self.dialOffloadPool
            .run {
                Result {
                    try PortableQUICClientConnection.openConnectedUDPSocket(
                        host: host, port: port, addressFilter: filter
                    )
                }
            }
            .get()
        let conn = PortableQUICClientConnection(
            host: host,
            port: port,
            fd: fd,
            alpnProtocols: alpnProtocols,
            anchors: anchors
        )
        try await conn.performHandshake(timeout: handshakeTimeout)
        return conn
    }
}
