//
//  QUICLossTimeout.swift
//  HTTPQUIC
//
//  RFC 9002 §6.1.2 and §6.2.4: what a loss detection timeout asks the connection to send.
//

/// What a loss detection timeout asks the connection to send.
public enum QUICLossTimeout: Sendable, Equatable {
    /// Packets were declared lost; resend these frames.
    case lost(QUICPacketSpace, frames: [QUICFrame])
    /// Send one ack-eliciting probe in this space: these frames, or a PING when empty (§6.2.4).
    case probe(QUICPacketSpace, frames: [QUICFrame])

    /// The packet number space to send in.
    public var space: QUICPacketSpace {
        switch self {
            case .lost(let space, _), .probe(let space, _):
                space
        }
    }

    /// What to send: the lost or oldest unacknowledged frames, or a PING for a probe with none.
    public var payload: [QUICFrame] {
        switch self {
            case .lost(_, let frames):
                frames
            case .probe(_, let frames):
                frames.isEmpty ? [.ping] : frames
        }
    }

    /// Whether this is a probe, whose frames came from one packet and go out in one.
    public var isProbe: Bool {
        if case .probe = self {
            true
        }
        else {
            false
        }
    }
}
