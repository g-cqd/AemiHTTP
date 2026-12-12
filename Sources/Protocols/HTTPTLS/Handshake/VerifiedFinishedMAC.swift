//
//  VerifiedFinishedMAC.swift
//  HTTPTLS
//
//  Swift 6 non-copyable (`~Copyable`) cryptographic typestate witness for RFC 8446 §4.4.4
//  (`Finished`). Its `private init()` ensures only constant-time `Finished` MAC verification
//  can mint a witness permitting transition into `.connected`.
//

internal import AemiKernels
internal import Contracts
internal import Crypto

/// Single-use, zero-cost typestate proof that a peer's RFC 8446 §4.4.4 `Finished` HMAC matched
/// the handshake transcript in constant time.
///
@Proof(.establishes, .smt2("tls13_client_handshake!s6"))
@Proof(.establishes, .smt2("tls13_server_handshake!step_ev3"))
struct VerifiedFinishedMAC: ~Copyable {
    private init() {
        // Witness token: constructible exclusively by `verifyClientFinished` / `verifyServerFinished`.
    }

    /// Verifies the client's RFC 8446 §4.4.4 `Finished` MAC in constant time and mints a witness.
    static func verifyClientFinished(
        _ message: TLSHandshakeCoalescer.Message,
        suite: TLSCipherSuite,
        ladder: TLSKeySchedule,
        clientSecret: SymmetricKey,
        transcriptHash: [UInt8]
    ) throws(TLSHandshakeError) -> Self {
        let verifyData = try TLSFinishedCodec.parseVerifyData(message, hash: suite.hash)
        let verified = suite.hash.isValidAuthenticationCode(
            verifyData,
            key: ladder.finishedKey(for: clientSecret),
            message: transcriptHash
        )
        guard verified else {
            throw .invalidFinished  // §4.4.4 — decrypt_error
        }
        return Self()
    }

    /// Verifies the server's RFC 8446 §4.4.4 `Finished` MAC in constant time and mints a witness.
    static func verifyServerFinished(
        _ message: TLSHandshakeCoalescer.Message,
        suite: TLSCipherSuite,
        ladder: TLSKeySchedule,
        serverSecret: SymmetricKey,
        transcriptHash: [UInt8]
    ) throws(TLSHandshakeError) -> Self {
        let peerVerifyData = try TLSFinishedCodec.parseVerifyData(message, hash: suite.hash)
        let expected = ladder.finishedVerifyData(
            trafficSecret: serverSecret,
            transcriptHash: transcriptHash
        )
        guard AemiKernels.constantTimeEqual(Array(peerVerifyData), expected) else {
            throw .invalidFinished  // §4.4.4 — decrypt_error
        }
        return Self()
    }
}
