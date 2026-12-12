//
//  TLSHandshakeAutomaton+Generated.swift
//  HTTPTLS
//
//  GENERATED FILE — DO NOT EDIT BY HAND.
//  Source of truth: `docs/formal/specs/protocol_models.json`
//  Regenerate with: `python3 scripts/generate-formal-models.py`
//

internal import Contracts

/// RFC 8446 §5.5 record-layer protection limits generated from the formal protocol specification.
enum TLSRecordFormalLimits {
    /// AES-128-GCM / AES-256-GCM soft record limit (⌊2^24.5⌋ full-size records, RFC 8446 §5.5).
    static let aesGcmSoftLimit: UInt64 = 23_726_566
    /// ChaCha20-Poly1305 soft record limit (below 2^64 - 1 hard sequence bound, RFC 8446 §5.5).
    static let chaChaSoftLimit: UInt64 = 18_446_744_073_709_551_614
    /// Proactive KeyUpdate lead margin before hard ``TLSRecordError/recordLimitReached``.
    static let keyUpdateMargin: UInt64 = 65_536
}

extension TLSServerHandshakeState: FormalAutomatonState {
    private static let allowedTransitionMasks: [UInt16] = [
        0x00D6, 0x00D4, 0x00D8, 0x00D0, 0x00E0, 0x00E0, 0x0040, 0x0080
    ]

    private var formalOrdinal: Int {
        switch self {
            case .expectingClientHello:
                0
            case .expectingRetriedClientHello:
                1
            case .expectingClientCertificate:
                2
            case .expectingClientCertificateVerify:
                3
            case .expectingClientFinished:
                4
            case .connected:
                5
            case .closed:
                6
            case .failed:
                7
        }
    }

    /// Whether transitioning from `self` to `next` is permitted by the formally verified
    /// RFC 8446 §A.2 server handshake automaton (`docs/formal/tls13_server_handshake.smt2`).
    ///
    @Proof(.realizes, .smt2("tls13_server_handshake"))
    public func canTransition(to next: Self) -> Bool {
        (Self.allowedTransitionMasks[formalOrdinal] & (UInt16(1) << next.formalOrdinal)) != 0
    }
}

extension TLSClientHandshakeState: FormalAutomatonState {
    /// Whether `self` is an absorbing terminal state (`.closed`).
    public var isTerminal: Bool {
        self == .closed
    }

    private static let allowedTransitionMasks: [UInt16] = [
        0x0202, 0x020C, 0x0208, 0x0290, 0x0260, 0x0240, 0x0280, 0x0300, 0x0300, 0x0200
    ]

    private var formalOrdinal: Int {
        switch self {
            case .idle:
                0
            case .expectingServerHello:
                1
            case .expectingRetriedServerHello:
                2
            case .expectingEncryptedExtensions:
                3
            case .expectingServerCertificateOrRequest:
                4
            case .expectingServerCertificate:
                5
            case .expectingServerCertificateVerify:
                6
            case .expectingServerFinished:
                7
            case .connected:
                8
            case .closed:
                9
        }
    }

    /// Whether transitioning from `self` to `next` is permitted by the formally verified
    /// RFC 8446 §A.1 client handshake automaton (`docs/formal/tls13_client_handshake.smt2`).
    ///
    @Proof(.realizes, .smt2("tls13_client_handshake"))
    public func canTransition(to next: Self) -> Bool {
        (Self.allowedTransitionMasks[formalOrdinal] & (UInt16(1) << next.formalOrdinal)) != 0
    }
}
