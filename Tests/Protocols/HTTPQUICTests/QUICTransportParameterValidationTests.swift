import HTTPCore
import HTTPQUIC
import Testing

/// RFC 9000 §7.3, §7.4 and §18.2 (`docs/standards/rfc9000.txt`): what a peer's transport parameters
/// must and must not contain, and how they authenticate the connection IDs of the handshake.
@Suite("QUIC transport parameters are validated and authenticate connection IDs")
struct QUICTransportParameterValidationTests {
    private static let clientCID: [UInt8] = [0xC1, 0xC2, 0xC3, 0xC4]
    private static let serverCID: [UInt8] = [0x51, 0x52, 0x53, 0x54]
    private static let originalDCID: [UInt8] = Array(repeating: 0x0D, count: 8)

    /// One parameter: id, then its value, length-prefixed (§18).
    private static func parameter(_ id: UInt64, _ value: [UInt8]) -> [UInt8] {
        varint(id) + varint(UInt64(value.count)) + value
    }

    private static func varint(_ value: UInt64) -> [UInt8] {
        var out: [UInt8] = []
        QUICVarint.encode(value, into: &out)
        return out
    }

    private static var clientBase: [UInt8] { parameter(0x0F, clientCID) }
    private static var serverBase: [UInt8] {
        parameter(0x00, originalDCID) + parameter(0x0F, serverCID)
    }

    private static let invalid = QUICProtocolError.self

    private static func expectInvalid(_ bytes: [UInt8], from sender: QUICEndpointRole) {
        #expect(throws: invalid) {
            _ = try QUICTransportParameters.decode(bytes, sentBy: sender)
        }
        do {
            _ = try QUICTransportParameters.decode(bytes, sentBy: sender)
        }
        catch {
            guard case .transport(let code, _) = error else {
                Issue.record("expected a transport error, got \(error)")
                return
            }
            #expect(code == .transportParameter, "\(error)")
        }
    }

    @Test("Valid parameters from either role decode")
    func validParameters() throws {
        let client = try QUICTransportParameters.decode(Self.clientBase, sentBy: .client)
        #expect(client.initialSourceConnectionID == Self.clientCID)
        let server = try QUICTransportParameters.decode(Self.serverBase, sentBy: .server)
        #expect(server.originalDestinationConnectionID == Self.originalDCID)
    }

    @Test(
        "A client sending a server-only parameter is TRANSPORT_PARAMETER_ERROR (§18.2)",
        arguments: [0x00, 0x02, 0x0D, 0x10] as [UInt64]
    )
    func serverOnlyParameterFromClient(id: UInt64) {
        let value =
            id == 0x02 ? Array(repeating: UInt8(7), count: 16) : [UInt8](repeating: 1, count: 8)
        Self.expectInvalid(Self.clientBase + Self.parameter(id, value), from: .client)
    }

    @Test("A missing initial_source_connection_id is TRANSPORT_PARAMETER_ERROR (§7.3)")
    func missingInitialSourceConnectionID() {
        Self.expectInvalid(Self.parameter(0x01, [0x00]), from: .client)
        Self.expectInvalid(Self.parameter(0x00, Self.originalDCID), from: .server)
    }

    @Test("A server without original_destination_connection_id is TRANSPORT_PARAMETER_ERROR (§7.3)")
    func missingOriginalDestinationFromServer() {
        Self.expectInvalid(Self.parameter(0x0F, Self.serverCID), from: .server)
    }

    @Test(
        "Out-of-range values are TRANSPORT_PARAMETER_ERROR (§7.4, §18.2, §4.6)",
        arguments: [
            (0x03, 1_199),  // max_udp_payload_size below 1200
            (0x0A, 21),  // ack_delay_exponent above 20
            (0x0B, 16_384),  // max_ack_delay of 2^14
            (0x0E, 1),  // active_connection_id_limit below 2
            (0x08, (1 << 60) + 1),  // initial_max_streams_bidi above 2^60
            (0x09, (1 << 60) + 1)  // initial_max_streams_uni above 2^60
        ] as [(UInt64, UInt64)]
    )
    func outOfRangeValues(id: UInt64, value: UInt64) {
        Self.expectInvalid(Self.clientBase + Self.parameter(id, Self.varint(value)), from: .client)
    }

    @Test("Duplicate parameters, malformed encodings and malformed fixed fields are errors (§7.4)")
    func malformedParameters() {
        Self.expectInvalid(Self.clientBase + Self.parameter(0x0F, Self.clientCID), from: .client)
        Self.expectInvalid(Self.clientBase + [0x01, 0x05, 0x00], from: .client)
        Self.expectInvalid(Self.clientBase + Self.parameter(0x0C, [0x00]), from: .client)
        Self.expectInvalid(Self.serverBase + Self.parameter(0x02, [1, 2, 3]), from: .server)
        let longCID = Self.parameter(0x0F, Array(repeating: 1, count: 21))
        Self.expectInvalid(Self.clientBase + longCID, from: .client)
    }

    // MARK: - Connection ID authentication (§7.3)

    @Test(
        "A server requires the client's initial_source_connection_id to match its Initial packets")
    func serverAuthenticatesClient() throws {
        let params = try QUICTransportParameters.decode(Self.clientBase, sentBy: .client)
        try params.authenticateClient(initialSourceConnectionID: Self.clientCID)
        #expect(throws: QUICProtocolError.self) {
            try params.authenticateClient(initialSourceConnectionID: [0xEE])
        }
    }

    @Test("A client requires the server's IDs to match what it sent and saw, Retry included")
    func clientAuthenticatesServer() throws {
        let params = try QUICTransportParameters.decode(Self.serverBase, sentBy: .server)
        try params.authenticateServer(
            originalDestinationConnectionID: Self.originalDCID,
            initialSourceConnectionID: Self.serverCID,
            retrySourceConnectionID: nil
        )
        #expect(throws: QUICProtocolError.self) {
            try params.authenticateServer(
                originalDestinationConnectionID: [0xEE],
                initialSourceConnectionID: Self.serverCID,
                retrySourceConnectionID: nil
            )
        }
        #expect(throws: QUICProtocolError.self) {
            try params.authenticateServer(
                originalDestinationConnectionID: Self.originalDCID,
                initialSourceConnectionID: [0xEE],
                retrySourceConnectionID: nil
            )
        }
        // After a Retry the server must echo the Retry's source ID; without one it must not send it.
        #expect(throws: QUICProtocolError.self) {
            try params.authenticateServer(
                originalDestinationConnectionID: Self.originalDCID,
                initialSourceConnectionID: Self.serverCID,
                retrySourceConnectionID: [0x77]
            )
        }
        let retried = try QUICTransportParameters.decode(
            Self.serverBase + Self.parameter(0x10, [0x77]),
            sentBy: .server
        )
        try retried.authenticateServer(
            originalDestinationConnectionID: Self.originalDCID,
            initialSourceConnectionID: Self.serverCID,
            retrySourceConnectionID: [0x77]
        )
        #expect(throws: QUICProtocolError.self) {
            try retried.authenticateServer(
                originalDestinationConnectionID: Self.originalDCID,
                initialSourceConnectionID: Self.serverCID,
                retrySourceConnectionID: nil
            )
        }
    }
}
