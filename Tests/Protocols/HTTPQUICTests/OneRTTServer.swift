import Crypto
import HTTPCore
import HTTPTLS
import HTTPTransport
import Synchronization

@testable import HTTPQUIC

//
//  OneRTTServer.swift
//  HTTPQUICTests
//
//  A portable server connection with 1-RTT keys installed and no handshake, for tests of what it
//  sends back.
//

/// A server connection with 1-RTT keys in place, recording every datagram it sends.
struct OneRTTServer {
    let connection: PortableQUICServerConnection
    let sent: SentDatagrams
    let clientKeys: QUICPacketProtection
    let serverKeys: QUICPacketProtection
    let serverCID: [UInt8]

    static let clientCID = Array(repeating: UInt8(0x22), count: 8)

    static func freshKeys() -> QUICPacketProtection {
        QUICPacketProtection(
            suite: .aes128GcmSha256,
            trafficSecret: SymmetricKey(size: .bits256)
        )
    }

    /// A connection past its handshake, as if the client had advertised `peerStreamCredit` octets
    /// of credit per stream it opens, and 16 MiB for the connection.
    static func make(peerStreamCredit: UInt64 = 1 << 24) -> Self {
        let sent = SentDatagrams()
        let clientKeys = Self.freshKeys()
        let serverKeys = Self.freshKeys()
        let connection = PortableQUICServerConnection(
            peer: TransportAddress(host: "127.0.0.1", port: 4_433),
            clientOriginalDCID: Array(repeating: 0x11, count: 8),
            peerConnectionID: clientCID,
            identitySelector: NoHandshake(),
            alpnProtocols: ["h3"]
        ) { datagram in
            sent.record(datagram)
        }
        let serverCID = connection.core.withLock { st in
            st.applicationReceive = clientKeys
            st.applicationSend = serverKeys
            st.handshakeComplete = true
            st.transport.handshakeConfirmed = true
            st.adoptPeerLimits(
                .permissivePeer(sourceConnectionID: clientCID, streamCredit: peerStreamCredit)
            )
            // Past its handshake, a server has validated the client's address (RFC 9000 §8.1).
            _ = st.amplification.validate()
            return st.localConnectionID
        }
        return Self(
            connection: connection,
            sent: sent,
            clientKeys: clientKeys,
            serverKeys: serverKeys,
            serverCID: serverCID
        )
    }

    func receivePing(_ number: UInt64) async throws {
        try await receive([.ping, .padding(count: 40)], number: number)
    }

    /// Delivers a 1-RTT packet carrying `frames`, sealed with the client's keys.
    func receive(_ frames: [QUICFrame], number: UInt64) async throws {
        let packet = try QUICPacketCodec.encodeShortHeader(
            dcid: serverCID,
            packetNumber: number,
            frames: frames,
            protector: clientKeys
        )
        _ = try await connection.handleDatagram(packet)
    }

    /// The frames of the 1-RTT packet `datagram` carries, decrypted with the server's keys.
    func frames(of datagram: [UInt8]) -> [QUICFrame] {
        let packets = try? QUICPacketCodec.decodeDatagram(
            datagram,
            localCIDLength: Self.clientCID.count,
            initialProtector: nil,
            handshakeProtector: nil,
            applicationProtector: serverKeys,
            largestReceived: [:]
        )
        guard case .shortHeader(_, _, let frames) = packets?.first else {
            return []
        }
        return frames
    }

    /// The ACK frame in the last datagram the server sent, if any.
    func lastAck() -> QUICFrame? {
        guard let last = sent.list.withLock(\.last) else {
            return nil
        }
        return frames(of: last)
            .first {
                if case .ack = $0 {
                    true
                }
                else {
                    false
                }
            }
    }

    /// The octets the server sent on `stream`, in every datagram so far, retransmissions included.
    func streamOctets(on stream: UInt64) -> Int {
        sent.list.withLock(\.self)
            .reduce(0) { total, datagram in
                var octets = 0
                for case .stream(let id, _, _, let data) in frames(of: datagram) where id == stream
                {
                    octets += data.count
                }
                return total + octets
            }
    }
}
