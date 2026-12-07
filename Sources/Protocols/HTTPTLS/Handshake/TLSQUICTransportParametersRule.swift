//
//  TLSQUICTransportParametersRule.swift
//  HTTPTLS
//
//  RFC 9001 §8.2 (`docs/standards/rfc9001.txt`): an endpoint using QUIC requires the peer's
//  quic_transport_parameters extension, and one not using QUIC refuses it.
//

/// The RFC 9001 §8.2 rule for the quic_transport_parameters extension.
enum TLSQUICTransportParametersRule {
    /// Returns the peer's parameters when the configurations agree on QUIC.
    ///
    /// `local` is this endpoint's own encoded parameters (`nil` without QUIC), `peer` what the
    /// peer's handshake carried.
    static func accept(
        local: [UInt8]?,
        peer: [UInt8]?
    ) throws(TLSHandshakeError) -> [UInt8]? {
        switch (local, peer) {
            case (.some, .none):
                throw .missingExtension(.quicTransportParameters)
            case (.none, .some):
                throw .unsupportedExtension(.quicTransportParameters)
            default:
                return peer
        }
    }
}
