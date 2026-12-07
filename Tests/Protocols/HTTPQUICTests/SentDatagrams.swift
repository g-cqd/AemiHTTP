import Synchronization

//
//  SentDatagrams.swift
//  HTTPQUICTests
//
//  Records what a connection sends, for tests that drive one without a socket.
//

/// Every datagram a connection sent, in order.
final class SentDatagrams: Sendable {
    let list = Mutex<[[UInt8]]>([])

    /// Records `datagram`, as a connection's send callback.
    func record(_ datagram: [UInt8]) {
        list.withLock { $0.append(datagram) }
    }

    deinit {
        // Holds only the recorded datagrams.
    }
}
