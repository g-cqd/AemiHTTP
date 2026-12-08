//
//  SendStep.swift
//  HTTPTransport
//
//  The outcome of one event-driven send step (``SendPump``).
//

/// How far one send step got before it had to stop.
enum SendStep: Sendable {
    case done
    case wouldBlock(offset: Int)
    case failed(errno: Int32)
    /// `sendfile(2)` hit the end of the file this many octets before the framed length.
    case fileEnded(short: Int)
}
