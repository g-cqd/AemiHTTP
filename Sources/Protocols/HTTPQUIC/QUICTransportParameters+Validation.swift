//
//  QUICTransportParameters+Validation.swift
//  HTTPQUIC
//
//  RFC 9000 §7.3, §7.4 and §18.2 (`docs/standards/rfc9000.txt`): the checks a peer's transport
//  parameters must pass, all raised as TRANSPORT_PARAMETER_ERROR, and the authentication of the
//  handshake's connection IDs that keeps an off-path attacker from substituting them.
//

/// Which endpoint of a QUIC connection sent something.
public enum QUICEndpointRole: Sendable, Equatable {
    case client
    case server
}

extension QUICTransportParameters {
    /// Parameters only a server may send (§18.2).
    static let serverOnlyIDs: Set<UInt64> = [0x00, 0x02, 0x0D, 0x10]
    /// The largest stream count a peer may grant (§4.6).
    static let maximumStreamCount: UInt64 = 1 << 60
    /// The longest connection ID QUIC v1 allows (§17.2).
    static let maximumConnectionIDLength = 20

    /// Decodes the transport parameters `sender` sent, rejecting what §7.3, §7.4 and §18.2 forbid.
    public static func decode(
        _ bytes: [UInt8],
        sentBy sender: QUICEndpointRole
    ) throws(QUICProtocolError) -> Self {
        let entries: [(id: UInt64, value: [UInt8])]
        let params: Self
        do {
            entries = try Self.entries(bytes)
            params = try decode(bytes)
        }
        catch {
            throw invalid("malformed transport parameters")
        }
        var seen = Set<UInt64>()
        for (id, value) in entries {
            guard seen.insert(id).inserted else {
                throw invalid("duplicate transport parameter \(id)")
            }
            guard sender == .server || !serverOnlyIDs.contains(id) else {
                throw invalid("server-only transport parameter \(id) from a client")
            }
            try checkFixedLength(id: id, value: value)
        }
        try params.checkValues(sentBy: sender)
        return params
    }

    /// Fields with a fixed or bounded length (§18.2).
    private static func checkFixedLength(id: UInt64, value: [UInt8]) throws(QUICProtocolError) {
        switch id {
            case 0x02 where value.count != 16:
                throw invalid("stateless_reset_token is not 16 bytes")
            case 0x0C where !value.isEmpty:
                throw invalid("disable_active_migration carries a value")
            case 0x00, 0x0F, 0x10:
                guard value.count <= maximumConnectionIDLength else {
                    throw invalid("connection ID transport parameter longer than 20 bytes")
                }
            default:
                break
        }
    }

    private func checkValues(sentBy sender: QUICEndpointRole) throws(QUICProtocolError) {
        guard initialSourceConnectionID != nil else {
            throw Self.invalid("initial_source_connection_id is missing")
        }
        guard sender == .client || originalDestinationConnectionID != nil else {
            throw Self.invalid("original_destination_connection_id is missing")
        }
        guard maxUDPPayloadSize >= 1_200 else {
            throw Self.invalid("max_udp_payload_size below 1200")
        }
        guard ackDelayExponent <= 20 else {
            throw Self.invalid("ack_delay_exponent above 20")
        }
        guard maxAckDelayMs < 1 << 14 else {
            throw Self.invalid("max_ack_delay of 2^14 or more")
        }
        guard activeConnectionIDLimit >= 2 else {
            throw Self.invalid("active_connection_id_limit below 2")
        }
        guard initialMaxStreamsBidi <= Self.maximumStreamCount,
            initialMaxStreamsUni <= Self.maximumStreamCount
        else {
            throw Self.invalid("initial_max_streams above 2^60")
        }
    }

    /// On the server: the client's `initial_source_connection_id` must equal the Source Connection
    /// ID of its Initial packets (§7.3).
    public func authenticateClient(
        initialSourceConnectionID seen: [UInt8]
    ) throws(QUICProtocolError) {
        guard initialSourceConnectionID == seen else {
            throw Self.invalid("initial_source_connection_id does not match the client's Initial")
        }
    }

    /// On the client: the server's IDs must equal the Destination ID the client first sent, the
    /// Source ID of the server's Initial, and the Source ID of a Retry if one was accepted (§7.3).
    public func authenticateServer(
        originalDestinationConnectionID sent: [UInt8],
        initialSourceConnectionID seen: [UInt8],
        retrySourceConnectionID retry: [UInt8]?
    ) throws(QUICProtocolError) {
        guard originalDestinationConnectionID == sent else {
            throw Self.invalid("original_destination_connection_id does not match")
        }
        guard initialSourceConnectionID == seen else {
            throw Self.invalid("initial_source_connection_id does not match the server's Initial")
        }
        guard retrySourceConnectionID == retry else {
            throw Self.invalid("retry_source_connection_id does not match the Retry")
        }
    }

    private static func invalid(_ reason: String) -> QUICProtocolError {
        .transport(.transportParameter, reason)
    }
}
