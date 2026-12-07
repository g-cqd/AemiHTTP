//
//  QUICTransportParameters.swift
//  HTTPQUIC
//
//  RFC 9000 §18 — QUIC transport parameters encoded inside TLS extension `0x0039`.
//

internal import HTTPCore

/// QUIC v1 transport parameters (RFC 9000 §18.2).
public struct QUICTransportParameters: Sendable, Equatable {
    /// Server's original destination connection ID (`0x00`).
    public var originalDestinationConnectionID: [UInt8]?
    /// Peer's initial source connection ID (`0x0F`).
    public var initialSourceConnectionID: [UInt8]?
    /// Source connection ID from a Retry packet (`0x10`).
    public var retrySourceConnectionID: [UInt8]?
    /// Idle timeout in milliseconds (`0x01`).
    public var maxIdleTimeoutMs: UInt64
    /// Maximum UDP payload size in bytes (`0x03`).
    public var maxUDPPayloadSize: UInt64
    /// Initial connection-level flow-control limit (`0x04`).
    public var initialMaxData: UInt64
    /// Initial flow-control limit for locally initiated bidirectional streams (`0x05`).
    public var initialMaxStreamDataBidiLocal: UInt64
    /// Initial flow-control limit for remotely initiated bidirectional streams (`0x06`).
    public var initialMaxStreamDataBidiRemote: UInt64
    /// Initial flow-control limit for unidirectional streams (`0x07`).
    public var initialMaxStreamDataUni: UInt64
    /// Initial maximum concurrent bidirectional streams (`0x08`).
    public var initialMaxStreamsBidi: UInt64
    /// Initial maximum concurrent unidirectional streams (`0x09`).
    public var initialMaxStreamsUni: UInt64
    /// Exponent used to decode ACK Delay fields (`0x0A`).
    public var ackDelayExponent: UInt64
    /// Maximum ACK delay in milliseconds (`0x0B`).
    public var maxAckDelayMs: UInt64
    /// Maximum number of active peer connection IDs (`0x0E`).
    public var activeConnectionIDLimit: UInt64

    /// Creates a QUIC v1 transport parameter set with RFC 9000 defaults.
    public init(
        originalDestinationConnectionID: [UInt8]? = nil,
        initialSourceConnectionID: [UInt8]? = nil,
        retrySourceConnectionID: [UInt8]? = nil,
        maxIdleTimeoutMs: UInt64 = 30_000,
        maxUDPPayloadSize: UInt64 = 1_472,
        initialMaxData: UInt64 = 4 * 1_024 * 1_024,
        initialMaxStreamDataBidiLocal: UInt64 = 1 * 1_024 * 1_024,
        initialMaxStreamDataBidiRemote: UInt64 = 1 * 1_024 * 1_024,
        initialMaxStreamDataUni: UInt64 = 1 * 1_024 * 1_024,
        initialMaxStreamsBidi: UInt64 = 100,
        initialMaxStreamsUni: UInt64 = 16,
        ackDelayExponent: UInt64 = 3,
        maxAckDelayMs: UInt64 = 25,
        activeConnectionIDLimit: UInt64 = 2
    ) {
        self.originalDestinationConnectionID = originalDestinationConnectionID
        self.initialSourceConnectionID = initialSourceConnectionID
        self.retrySourceConnectionID = retrySourceConnectionID
        self.maxIdleTimeoutMs = maxIdleTimeoutMs
        self.maxUDPPayloadSize = maxUDPPayloadSize
        self.initialMaxData = initialMaxData
        self.initialMaxStreamDataBidiLocal = initialMaxStreamDataBidiLocal
        self.initialMaxStreamDataBidiRemote = initialMaxStreamDataBidiRemote
        self.initialMaxStreamDataUni = initialMaxStreamDataUni
        self.initialMaxStreamsBidi = initialMaxStreamsBidi
        self.initialMaxStreamsUni = initialMaxStreamsUni
        self.ackDelayExponent = ackDelayExponent
        self.maxAckDelayMs = maxAckDelayMs
        self.activeConnectionIDLimit = activeConnectionIDLimit
    }

    private static func varintKeyPath(
        for id: UInt64
    ) -> WritableKeyPath<Self, UInt64>? {
        switch id {
            case 0x01:
                \.maxIdleTimeoutMs
            case 0x03:
                \.maxUDPPayloadSize
            case 0x04:
                \.initialMaxData
            case 0x05:
                \.initialMaxStreamDataBidiLocal
            case 0x06:
                \.initialMaxStreamDataBidiRemote
            case 0x07:
                \.initialMaxStreamDataUni
            case 0x08:
                \.initialMaxStreamsBidi
            case 0x09:
                \.initialMaxStreamsUni
            case 0x0A:
                \.ackDelayExponent
            case 0x0B:
                \.maxAckDelayMs
            case 0x0E:
                \.activeConnectionIDLimit
            default:
                nil
        }
    }

    /// Encodes these transport parameters for TLS extension `0x0039`.
    public func encode() -> [UInt8] {
        var out: [UInt8] = []
        func appendBytes(_ id: UInt64, _ value: [UInt8]) {
            QUICVarint.encode(id, into: &out)
            QUICVarint.encode(UInt64(value.count), into: &out)
            out.append(contentsOf: value)
        }
        func appendVarint(_ id: UInt64, _ value: UInt64) {
            var buf: [UInt8] = []
            QUICVarint.encode(value, into: &buf)
            appendBytes(id, buf)
        }
        if let odcid = originalDestinationConnectionID { appendBytes(0x00, odcid) }
        appendVarint(0x01, maxIdleTimeoutMs)
        appendVarint(0x03, maxUDPPayloadSize)
        appendVarint(0x04, initialMaxData)
        appendVarint(0x05, initialMaxStreamDataBidiLocal)
        appendVarint(0x06, initialMaxStreamDataBidiRemote)
        appendVarint(0x07, initialMaxStreamDataUni)
        appendVarint(0x08, initialMaxStreamsBidi)
        appendVarint(0x09, initialMaxStreamsUni)
        appendVarint(0x0A, ackDelayExponent)
        appendVarint(0x0B, maxAckDelayMs)
        appendVarint(0x0E, activeConnectionIDLimit)
        if let iscid = initialSourceConnectionID { appendBytes(0x0F, iscid) }
        if let rscid = retrySourceConnectionID { appendBytes(0x10, rscid) }
        return out
    }

    /// Decodes QUIC transport parameters from TLS extension `0x0039` bytes, without the role and
    /// value checks of ``decode(_:sentBy:)``.
    public static func decode(_ bytes: [UInt8]) throws(QUICProtocolError) -> Self {
        var params = Self(
            maxIdleTimeoutMs: 0,
            maxUDPPayloadSize: 65_527,
            initialMaxData: 0,
            initialMaxStreamDataBidiLocal: 0,
            initialMaxStreamDataBidiRemote: 0,
            initialMaxStreamDataUni: 0,
            initialMaxStreamsBidi: 0,
            initialMaxStreamsUni: 0
        )
        for (id, value) in try entries(bytes) {
            switch id {
                case 0x00:
                    params.originalDestinationConnectionID = value
                case 0x0F:
                    params.initialSourceConnectionID = value
                case 0x10:
                    params.retrySourceConnectionID = value
                default:
                    if let keyPath = varintKeyPath(for: id) {
                        params[keyPath: keyPath] = try varintValue(value, id: id)
                    }
            }
        }
        return params
    }

    /// The `(id, value)` entries of an encoded parameter list, in order, duplicates included.
    static func entries(
        _ bytes: [UInt8]
    ) throws(QUICProtocolError) -> [(id: UInt64, value: [UInt8])] {
        try bytes.withUnsafeBytes {
            raw -> Result<[(id: UInt64, value: [UInt8])], QUICProtocolError> in
            Result { () throws(QUICProtocolError) in
                var reader = unsafe ByteReader(raw)
                var out: [(id: UInt64, value: [UInt8])] = []
                while reader.remaining > 0 {
                    guard let id = QUICVarint.decode(&reader),
                        let len = QUICVarint.decode(&reader),
                        len <= UInt64(reader.remaining),
                        let value = reader.takeBytes(Int(len), from: bytes)
                    else { throw .malformedPacket("truncated transport parameter") }
                    out.append((id, value))
                }
                return out
            }
        }
        .get()
    }

    /// The single variable-length integer a parameter value must consist of (§18).
    static func varintValue(_ value: [UInt8], id: UInt64) throws(QUICProtocolError) -> UInt64 {
        try value.withUnsafeBytes { raw -> Result<UInt64, QUICProtocolError> in
            Result { () throws(QUICProtocolError) in
                var reader = unsafe ByteReader(raw)
                guard let decoded = QUICVarint.decode(&reader), reader.remaining == 0 else {
                    throw .malformedPacket("malformed varint transport parameter \(id)")
                }
                return decoded
            }
        }
        .get()
    }
}
