//
//  QUICTransportParameters+Permissive.swift
//  HTTPQUIC
//
//  Transport parameters of a peer that grants ample credit everywhere, for driving a connection
//  without a handshake (tests, benchmarks): what a real handshake would have delivered from a
//  well-provisioned peer, so sending is limited only by the congestion window.
//

extension QUICTransportParameters {
    /// A peer advertising `streamCredit` octets per stream, 16 MiB per connection and 1,000 streams
    /// of each kind, with `sourceConnectionID` as its `initial_source_connection_id`.
    package static func permissivePeer(
        sourceConnectionID: [UInt8],
        streamCredit: UInt64 = 1 << 24
    ) -> Self {
        var params = Self()
        params.initialSourceConnectionID = sourceConnectionID
        params.initialMaxData = 1 << 24
        params.initialMaxStreamDataBidiLocal = streamCredit
        params.initialMaxStreamDataBidiRemote = streamCredit
        params.initialMaxStreamDataUni = streamCredit
        params.initialMaxStreamsBidi = 1_000
        params.initialMaxStreamsUni = 1_000
        return params
    }
}
