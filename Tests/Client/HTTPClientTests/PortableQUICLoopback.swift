import HTTPTLS
// swift-format sorts case-sensitively, SwiftLint does not; they disagree on this pair.
// swiftlint:disable:next sorted_imports
import HTTPTestSupport
import HTTPTransport

@testable import HTTPClient
@testable import HTTPQUIC

/// A portable QUIC server and its clients on loopback, for tests that need both ends.
enum PortableQUICLoopback {
    /// A started server with a fresh self-signed identity.
    struct Server {
        let transport: PortableQUICServerTransport
        /// The connections whose handshake completed.
        let accepted: AsyncStream<any QUICConnection>
        /// The certificate clients trust.
        let certificateDER: [UInt8]

        /// Connects a client with `idleTimeout`, directly or through a relay on `relayPort`, and
        /// completes its handshake.
        func connect(
            idleTimeout: Duration = .seconds(30),
            via relayPort: UInt16? = nil
        ) async throws -> PortableQUICClientConnection {
            let port = relayPort ?? transport.boundPort
            let connection = PortableQUICClientConnection(
                host: "127.0.0.1",
                port: port,
                fd: try PortableQUICClientConnection.openConnectedUDPSocket(
                    host: "127.0.0.1",
                    port: port
                ),
                alpnProtocols: ["h3"],
                anchors: try TLSTrustAnchors(rootsDER: [certificateDER]),
                idleTimeout: idleTimeout
            )
            try await connection.performHandshake(timeout: TestLivenessBudget.scaled(.seconds(10)))
            return connection
        }

        /// Stops the server.
        func shutdown() async {
            await transport.shutdown()
        }
    }

    /// Starts a server on an ephemeral loopback port.
    static func start(
        idleTimeout: Duration = .seconds(30),
        addressValidation: QUICAddressValidation = .never
    ) async throws -> Server {
        let (identity, certDER) = try PortableQUICEndToEndTests.makeSelfSignedIdentity()
        let transport = PortableQUICServerTransport(
            host: "127.0.0.1",
            port: 0,
            identity: identity,
            alpnProtocols: ["h3"],
            idleTimeout: idleTimeout,
            addressValidation: addressValidation
        )
        let accepted = try await transport.start(admission: nil)
        return Server(transport: transport, accepted: accepted, certificateDER: certDER)
    }
}
