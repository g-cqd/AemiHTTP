internal import HTTPTLS

//
//  QUICFrame+Closing.swift
//  HTTPQUIC
//
//  The CONNECTION_CLOSE an endpoint sends when it gives up on a connection (RFC 9000 §10.2, §19.19),
//  chosen in one place for every way a connection can fail: a transport violation keeps its
//  RFC 9000 §20.1 code, a TLS failure becomes CRYPTO_ERROR 0x100 + alert (RFC 9001 §4.8), and the
//  peer's own close sends nothing (draining, §10.2.2).
//

extension QUICFrame {
    /// The transport error code that wraps an application close outside 1-RTT packets (§20.1).
    static let applicationErrorCode: UInt64 = 0x0C
    /// The first CRYPTO_ERROR code; a TLS alert `a` is `0x100 + a` (RFC 9001 §4.8).
    static let cryptoErrorBase: UInt64 = 0x100

    /// The CONNECTION_CLOSE for an application closing with `errorCode` (frame type 0x1d).
    public static func applicationClose(_ errorCode: UInt64) -> Self {
        .connectionClose(isApplication: true, errorCode: errorCode, frameType: nil, reason: "")
    }

    /// The CONNECTION_CLOSE to send after `error`, or `nil` when nothing may be sent.
    public static func closing(after error: any Error) -> Self? {
        let (code, reason): (UInt64, String)
        switch error {
            case QUICProtocolError.connectionClosed:
                // The peer closed: the endpoint drains and sends nothing more (§10.2.2).
                return nil
            case QUICProtocolError.transport(let transport, let message):
                (code, reason) = (transport.rawValue, message)
            case QUICProtocolError.malformedFrame(let message):
                (code, reason) = (QUICTransportErrorCode.frameEncoding.rawValue, message)
            case QUICProtocolError.malformedPacket(let message):
                (code, reason) = (QUICTransportErrorCode.protocolViolation.rawValue, message)
            case let failure as TLSHandshakeError:
                guard let alert = failure.alertDescription else {
                    (code, reason) = (QUICTransportErrorCode.internalError.rawValue, "TLS")
                    break
                }
                (code, reason) = (cryptoErrorBase + UInt64(alert.rawValue), "TLS alert")
            default:
                (code, reason) = (QUICTransportErrorCode.internalError.rawValue, "")
        }
        return .connectionClose(isApplication: false, errorCode: code, frameType: 0, reason: reason)
    }

    /// This close as it may be sent in a `space` packet: an application close becomes a transport
    /// APPLICATION_ERROR outside 1-RTT, so the reason cannot leak before keys confirm the peer
    /// (RFC 9000 §10.2.3).
    public func sendable(in space: QUICPacketSpace) -> Self {
        guard space != .application, case .connectionClose(true, _, _, _) = self else {
            return self
        }
        return .connectionClose(
            isApplication: false,
            errorCode: Self.applicationErrorCode,
            frameType: 0,
            reason: ""
        )
    }
}
