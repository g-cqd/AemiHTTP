//
//  QUICLossTimerEvent.swift
//  HTTPQUIC
//
//  RFC 9002 §6.1.2 and §6.2: the two reasons the loss detection timer is armed.
//

/// Why the loss detection timer is armed.
public enum QUICLossTimerEvent: Sendable, Equatable {
    /// A packet below an acknowledged one becomes lost by time (§6.1.2).
    case timeThreshold(QUICPacketSpace)
    /// No acknowledgement arrived within the probe timeout (§6.2).
    case probe(QUICPacketSpace)
}
