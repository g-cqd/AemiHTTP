//
//  VerifiedPeerCertificateVerify.swift
//  HTTPTLS
//
//  Swift 6 non-copyable (`~Copyable`) cryptographic typestate witness for RFC 8446 §4.4.3
//  (`CertificateVerify`). Its `private init()` ensures only `verify(_:expecting:chain:transcript:)`
//  can mint a witness after signature verification succeeds.
//

/// Single-use, zero-cost typestate proof that a peer's RFC 8446 §4.4.3 `CertificateVerify`
/// signature verified against the leaf certificate and running handshake transcript.
///
internal import Contracts

@Proof(.establishes, .smt2("tls13_client_handshake!s5"))
@Proof(.establishes, .smt2("tls13_server_handshake!step_ev2"))
struct VerifiedPeerCertificateVerify: ~Copyable {
    private init() {
        // Witness token: constructible exclusively by `verify(_:expecting:chain:transcript:)`.
    }

    /// Verifies the peer's `CertificateVerify` message and mints a single-use witness on success.
    static func verify(
        _ message: TLSHandshakeCoalescer.Message,
        expecting expectation: TLSCertificateVerify.PeerExpectation,
        chain: [[UInt8]],
        transcript: inout TLSTranscriptHash?
    ) throws(TLSHandshakeError) -> Self {
        try TLSCertificateVerify.verifyPeer(
            message,
            expecting: expectation,
            chain: chain,
            transcript: &transcript
        )
        return Self()
    }
}
