import AemiKernel
public import HTTPConcurrency
public import HTTPCore

//
//  PortableQUICTransportState.swift
//  HTTPQUIC
//
//  The transport state the portable QUIC client and server connections share field for field:
//  packet numbers, received packets and ACK timing, loss recovery, CRYPTO and stream send state, the
//  send queue, streams and the stream ledger. Each connection embeds one, under its own lock, beside
//  what only its role needs (TLS, keys, timers, idle and admission state).
//

/// Per-connection QUIC transport state common to both roles.
///
/// Always owned exclusively under a connection's `Mutex<CoreState>`; reference semantics avoid
/// copying all transport dictionaries and recovery state on every `PortableQUICSendState` witness call.
public final class PortableQUICTransportState {
    /// Loss recovery for sent packets.
    public var recovery = QUICLossRecovery()
    /// The next packet number of each packet number space.
    public var nextPN: [QUICPacketSpace: UInt64] = [.initial: 0, .handshake: 0, .application: 0]
    /// The largest packet number received in each space.
    public var largestRecvPN: [QUICPacketSpace: UInt64] = [:]
    /// The packet numbers received in each space, for duplicates and ACK ranges.
    public var receivedPackets: [QUICPacketSpace: QUICReceivedPackets] = [:]
    /// Stream data waiting for the congestion window and the peer's credit (RFC 9002 §7).
    public var sendQueue = QUICSendQueue(chunkSize: QUICSendQueue.defaultChunkSize)
    /// Token-bucket pacer for large congestion-window bursts (RFC 9002 §7.7).
    public var pacer = QUICPacer()
    /// The peer's transport parameters, once the handshake delivered them.
    public var peerTransportParameters: QUICTransportParameters? = nil
    /// Whether each space owes the peer an ACK.
    public var ackNeeded: [QUICPacketSpace: Bool] = [:]
    /// CRYPTO data reassembly for each packet number space.
    public var cryptoReassemblers: [QUICPacketSpace: QUICByteReassembler] = [:]
    /// How many CRYPTO bytes were sent in each space.
    public var cryptoSendOffset: [QUICPacketSpace: UInt64] = [.initial: 0, .handshake: 0]
    /// How many bytes were sent on each stream.
    public var streamSendOffset: [QUICStreamID: UInt64] = [:]
    /// The channel of each tracked stream.
    public var streamBoxes: [QUICStreamID: PortableQUICStream] = [:]
    /// When the 1-RTT ACK is due (RFC 9000 §13.2).
    public var ackSchedule = QUICAckSchedule(
        maxAckDelay: .milliseconds(Int64(QUICTransportParameters().maxAckDelayMs))
    )
    /// Whether the handshake is confirmed (RFC 9001 §4.1.2): for a server once it completes, for a
    /// client only once HANDSHAKE_DONE arrives, which can be lost and come later.
    public var handshakeConfirmed = false
    /// Number of 1-RTT packets encrypted under the current sending key phase (RFC 9001 §6.6).
    ///
    /// Reset to 0 on every RFC 9001 §6.1 Key Update.
    public var applicationPacketsEncrypted: UInt64 = 0
    /// Connection-lifetime count of packets that failed AEAD authentication (RFC 9001 §6.6).
    public var failedDecryptions: UInt64 = 0
    /// Rolling-window flood budget for cheap QUIC control frames (`PING`, `PATH_CHALLENGE`,
    /// `NEW_CONNECTION_ID`, `RETIRE_CONNECTION_ID`, `NEW_TOKEN`; RFC 9000 §21.4 / §21.11).
    public var controlFrameBudget: RollingRateBudget
    /// Monotonic clock driving ``controlFrameBudget`` rollover (injectable for deterministic tests).
    public let clock: MonotonicNowProvider
    /// Stream admission, flow-control credit and stream lifetime.
    public var ledger: QUICStreamLedger

    /// Default per-second rolling cap for cheap QUIC control frames before closing with
    /// `PROTOCOL_VIOLATION` (RFC 9000 §21.4 / §21.11).
    public static let defaultControlFramesPerInterval = 1_000
    /// Default rolling interval (`1` second in nanoseconds).
    public static let defaultControlFrameIntervalNanos: MonotonicNanoseconds = 1_000_000_000

    /// Creates the state of a connection that advertised `limits`, as client or server.
    public init(
        isServer: Bool,
        limits: QUICTransportParameters,
        maxControlFramesPerInterval: Int = PortableQUICTransportState
            .defaultControlFramesPerInterval,
        controlFrameIntervalNanos: MonotonicNanoseconds = PortableQUICTransportState
            .defaultControlFrameIntervalNanos,
        now: @escaping MonotonicNowProvider = LiveClock.monotonicNanoseconds
    ) {
        self.clock = now
        self.controlFrameBudget = RollingRateBudget(
            limit: maxControlFramesPerInterval,
            interval: controlFrameIntervalNanos,
            start: now()
        )
        ledger = QUICStreamLedger(isServer: isServer, limits: limits)
    }

    deinit {
        // All stored collections release their own buffers.
    }
}
