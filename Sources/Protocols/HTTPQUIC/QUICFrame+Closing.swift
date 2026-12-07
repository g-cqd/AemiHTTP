//
//  QUICFrame+Closing.swift
//  HTTPQUIC
//
//  The CONNECTION_CLOSE an endpoint sends when it gives up on a connection (RFC 9000 §10.2, §19.19).
//

extension QUICFrame {
    /// The CONNECTION_CLOSE for an application closing with `errorCode` (frame type 0x1d).
    public static func applicationClose(_ errorCode: UInt64) -> Self {
        .connectionClose(isApplication: true, errorCode: errorCode, frameType: nil, reason: "")
    }

    /// The CONNECTION_CLOSE after `error`: a transport violation names its RFC 9000 §20.1 code
    /// (frame type 0x1c); anything else closes as the application with code 0.
    public static func closing(after error: QUICProtocolError) -> Self {
        guard case .transport(let code, let reason) = error else {
            return applicationClose(0)
        }
        return .connectionClose(
            isApplication: false,
            errorCode: code.rawValue,
            frameType: 0,
            reason: reason
        )
    }
}
