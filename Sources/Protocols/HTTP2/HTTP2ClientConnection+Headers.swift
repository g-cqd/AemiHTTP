internal import AemiKernel
internal import HPACK
internal import HTTPConcurrency
internal import HTTPCore

extension HTTP2ClientConnection {
    mutating func handlePing(header: HTTP2FrameHeader, payload: [UInt8]) throws(HTTP2Error) {
        guard header.streamID == .connection, payload.count == 8 else {
            throw .connection(.frameSizeError, "PING must be 8 octets on stream 0")
        }
        try chargeControlFrame()
        if !header.flags.contains(.ack) {
            payload.withUnsafeBytes { raw in writer.writePingAck(unsafe raw.bytes) }
        }
    }

    /// Charges one cheap control-plane frame (PING, SETTINGS, PRIORITY, unknown, empty DATA)
    /// against the client's rolling flood budget (CVE-2019-9512/9513/9515/9518).
    mutating func chargeControlFrame() throws(HTTP2Error) {
        if budgetWindow.rolledOver(at: LiveMonotonicClock.now()) {
            controlFrameBudget = 0
        }
        controlFrameBudget += 1
        guard controlFrameBudget <= maxControlFramesPerInterval else {
            throw .connection(.enhanceYourCalm, "excessive server control-plane frames")
        }
    }

    mutating func handleRstStream(
        header: HTTP2FrameHeader,
        payload: [UInt8],
        into events: inout [Event]
    ) throws(HTTP2Error) {
        guard header.streamID != .connection, payload.count == 4 else {
            throw .connection(.frameSizeError, "RST_STREAM must be 4 octets on a non-zero stream")
        }
        let rawCode =
            (UInt32(payload[0]) << 24) | (UInt32(payload[1]) << 16) | (UInt32(payload[2]) << 8)
            | UInt32(payload[3])
        let code = HTTP2ErrorCode(rawValue: rawCode) ?? .internalError
        streams.removeValue(forKey: header.streamID)
        streamOrder.removeAll { $0 == header.streamID }
        events.append(.streamReset(streamID: header.streamID, code: code))
    }

    mutating func handleGoAway(
        header: HTTP2FrameHeader,
        payload: [UInt8],
        into events: inout [Event]
    ) throws(HTTP2Error) {
        guard header.streamID == .connection, payload.count >= 8 else {
            throw .connection(.frameSizeError, "GOAWAY must be >= 8 octets on stream 0")
        }
        let rawID =
            ((UInt32(payload[0]) << 24) | (UInt32(payload[1]) << 16) | (UInt32(payload[2]) << 8)
                | UInt32(payload[3]))
            & 0x7FFF_FFFF
        let rawCode =
            (UInt32(payload[4]) << 24) | (UInt32(payload[5]) << 16) | (UInt32(payload[6]) << 8)
            | UInt32(payload[7])
        let lastID = HTTP2StreamID(rawID)
        let code = HTTP2ErrorCode(rawValue: rawCode) ?? .internalError
        receivedGoAway = true
        events.append(.goAway(lastStreamID: lastID, code: code))
    }

    // MARK: - Outbound encoding & flow control

    static func encodeRequestFields(_ request: HTTPRequest) -> [HPACKField] {
        var fields: [HPACKField] = [
            HPACKField(name: ":method", value: request.method.rawValue),
            HPACKField(name: ":scheme", value: request.scheme ?? "https"),
            HPACKField(name: ":path", value: request.path.isEmpty ? "/" : request.path)
        ]
        if let authority = request.authority ?? request.effectiveAuthority {
            fields.append(HPACKField(name: ":authority", value: authority))
        }
        for field in request.headerFields {
            let lower = field.name.canonicalName
            // RFC 9113 §8.2.2 forbids connection-specific headers and `host` (replaced by `:authority`)
            if lower == "connection" || lower == "keep-alive" || lower == "proxy-connection"
                || lower == "transfer-encoding" || lower == "upgrade" || lower == "host"
            {
                continue
            }
            fields.append(HPACKField(name: lower, value: field.value))
        }
        return fields
    }

    mutating func writeHeaderBlock(streamID: HTTP2StreamID, block: [UInt8], endStream: Bool) {
        let maxSize = max(16_384, peerSettings.maxFrameSize)
        if block.count <= maxSize {
            var flags: HTTP2FrameFlags = [.endHeaders]
            if endStream { flags.insert(.endStream) }
            writer.writeFrame(.headers, flags: flags, streamID: streamID, payload: block)
            return
        }
        var offset = 0
        var first = true
        while offset < block.count {
            let end = min(offset + maxSize, block.count)
            let last = end == block.count
            var flags: HTTP2FrameFlags = last ? [.endHeaders] : []
            if first, endStream { flags.insert(.endStream) }
            writer.writeFrame(
                first ? .headers : .continuation,
                flags: flags,
                streamID: streamID,
                payload: Array(block[offset ..< end])
            )
            first = false
            offset = end
        }
    }

    mutating func flushAllStreams() {
        for id in streamOrder {
            guard var stream = streams[id] else { continue }
            flushStreamData(streamID: id, stream: &stream)
            if stream.localClosed, stream.remoteClosed {
                streams.removeValue(forKey: id)
            }
            else {
                streams[id] = stream
            }
        }
        streamOrder.removeAll { streams[$0] == nil }
    }

    mutating func flushStreamData(streamID: HTTP2StreamID, stream: inout OutboundStream) {
        let maxFrame = max(16_384, peerSettings.maxFrameSize)
        while stream.hasPendingData {
            let remaining = stream.pendingData.count - stream.pendingOffset
            let budget = min(
                remaining,
                min(maxFrame, min(connectionSendWindow.available, stream.sendWindow.available))
            )
            guard budget > 0 else {
                return
            }
            _ = connectionSendWindow.reserve(budget)
            _ = stream.sendWindow.reserve(budget)
            let end = stream.pendingOffset + budget
            let isFinal = end == stream.pendingData.count && stream.endStreamQueued
            writer.writeData(
                streamID: streamID,
                endStream: isFinal,
                stream.pendingData[stream.pendingOffset ..< end]
            )
            stream.pendingOffset = end
            if isFinal {
                stream.endStreamQueued = false
                stream.localClosed = true
            }
        }
        if !stream.hasPendingData {
            stream.pendingData.removeAll(keepingCapacity: false)
            stream.pendingOffset = 0
            if stream.endStreamQueued, !stream.localClosed {
                writer.writeData(streamID: streamID, endStream: true, [][...])
                stream.endStreamQueued = false
                stream.localClosed = true
            }
        }
    }
}
