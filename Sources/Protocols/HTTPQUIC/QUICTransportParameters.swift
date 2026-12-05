//
//  QUICTransportParameters.swift
//  HTTPQUIC
//
//  RFC 9000 §18 — QUIC transport parameters encoded inside TLS extension `0x0039`.
//

internal import HTTPCore

/// QUIC v1 transport parameters (RFC 9000 §18.2).
public struct QUICTransportParameters: Sendable, Equatable {
    public var originalDestinationConnectionID: [UInt8]?
    public var initialSourceConnectionID: [UInt8]?
    public var retrySourceConnectionID: [UInt8]?
    public var maxIdleTimeoutMs: UInt64
    public var maxUDPPayloadSize: UInt64
    public var initialMaxData: UInt64
    public var initialMaxStreamDataBidiLocal: UInt64
    public var initialMaxStreamDataBidiRemote: UInt64
    public var initialMaxStreamDataUni: UInt64
    public var initialMaxStreamsBidi: UInt64
    public var initialMaxStreamsUni: UInt64
    public var ackDelayExponent: UInt64
    public var maxAckDelayMs: UInt64
    public var activeConnectionIDLimit: UInt64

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
    ) -> WritableKeyPath<QUICTransportParameters, UInt64>? {
        switch id {
            case 0x01: \.maxIdleTimeoutMs
            case 0x03: \.maxUDPPayloadSize
            case 0x04: \.initialMaxData
            case 0x05: \.initialMaxStreamDataBidiLocal
            case 0x06: \.initialMaxStreamDataBidiRemote
            case 0x07: \.initialMaxStreamDataUni
            case 0x08: \.initialMaxStreamsBidi
            case 0x09: \.initialMaxStreamsUni
            case 0x0A: \.ackDelayExponent
            case 0x0B: \.maxAckDelayMs
            case 0x0E: \.activeConnectionIDLimit
            default: nil
        }
    }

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

    public static func decode(_ bytes: [UInt8]) throws(QUICProtocolError) -> QUICTransportParameters
    {
        var params = QUICTransportParameters(
            maxIdleTimeoutMs: 0,
            maxUDPPayloadSize: 65_527,
            initialMaxData: 0,
            initialMaxStreamDataBidiLocal: 0,
            initialMaxStreamDataBidiRemote: 0,
            initialMaxStreamDataUni: 0,
            initialMaxStreamsBidi: 0,
            initialMaxStreamsUni: 0
        )
        try bytes.withUnsafeBytes { raw -> Result<Void, QUICProtocolError> in
            Result { () throws(QUICProtocolError) in
                var reader = unsafe ByteReader(raw)
                while reader.remaining > 0 {
                    guard let id = QUICVarint.decode(&reader),
                        let len = QUICVarint.decode(&reader),
                        len <= UInt64(reader.remaining)
                    else { throw .malformedPacket("truncated transport parameter") }
                    let n = Int(len)
                    let value = reader.takeBytes(n, from: bytes)!
                    func varint() throws(QUICProtocolError) -> UInt64 {
                        try value.withUnsafeBytes { vr -> Result<UInt64, QUICProtocolError> in
                            Result { () throws(QUICProtocolError) in
                                var r = unsafe ByteReader(vr)
                                guard let v = QUICVarint.decode(&r), r.remaining == 0 else {
                                    throw .malformedPacket(
                                        "malformed varint transport parameter \(id)")
                                }
                                return v
                            }
                        }
                        .get()
                    }
                    if id == 0x00 {
                        params.originalDestinationConnectionID = value
                    }
                    else if id == 0x0F {
                        params.initialSourceConnectionID = value
                    }
                    else if id == 0x10 {
                        params.retrySourceConnectionID = value
                    }
                    else if let keyPath = Self.varintKeyPath(for: id) {
                        params[keyPath: keyPath] = try varint()
                    }
                }
            }
        }
        .get()
        return params
    }
}
