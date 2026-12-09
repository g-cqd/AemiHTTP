internal import AemiKernel
internal import HPACK
internal import HTTPCore

extension HTTP2ClientConnection {
    // swiftlint:disable:next cyclomatic_complexity
    mutating func processFrame(
        header: HTTP2FrameHeader,
        payload: ArraySlice<UInt8>,
        into events: inout [Event]
    ) throws(HTTP2Error) {
        if headerAccumulator.isExpectingContinuation {
            guard header.type == .continuation, header.streamID == headerAccumulator.expectedStream
            else {
                throw .connection(.protocolError, "expected CONTINUATION frame on stream")
            }
        }
        if !sawServerSettings {
            guard header.type == .settings, !header.flags.contains(.ack),
                header.streamID == .connection
            else {
                throw .connection(.protocolError, "first server frame must be non-ACK SETTINGS")
            }
            sawServerSettings = true
        }

        switch header.type {
            case .settings:
                try handleSettings(header: header, payload: Array(payload))
            case .headers:
                try handleHeaders(header: header, payload: Array(payload), into: &events)
            case .continuation:
                try handleContinuation(header: header, payload: Array(payload), into: &events)
            case .data:
                try handleData(header: header, payload: payload, into: &events)
            case .windowUpdate:
                try handleWindowUpdate(header: header, payload: Array(payload))
            case .ping:
                try handlePing(header: header, payload: Array(payload))
            case .rstStream:
                try handleRstStream(header: header, payload: Array(payload), into: &events)
            case .goAway:
                try handleGoAway(header: header, payload: Array(payload), into: &events)
            case .pushPromise:
                throw .connection(
                    .protocolError, "PUSH_PROMISE received despite SETTINGS_ENABLE_PUSH=0"
                )
            case .priority:
                try chargeControlFrame()
            default:
                try chargeControlFrame()
        }
    }

    mutating func handleSettings(
        header: HTTP2FrameHeader, payload: [UInt8]
    ) throws(HTTP2Error) {
        guard header.streamID == .connection else {
            throw .connection(.protocolError, "SETTINGS on non-zero stream")
        }
        if header.flags.contains(.ack) {
            guard payload.isEmpty else {
                throw .connection(.frameSizeError, "SETTINGS ACK with non-empty payload")
            }
            try chargeControlFrame()
            return
        }
        try chargeControlFrame()
        let previousInitialWindow = peerSettings.initialWindowSize
        try payload.withUnsafeBytes { raw -> Result<Void, HTTP2Error> in
            Result { () throws(HTTP2Error) in try peerSettings.apply(unsafe raw.bytes) }
        }
        .get()
        let windowDelta = peerSettings.initialWindowSize - previousInitialWindow
        if windowDelta != 0 {
            for id in streamOrder {
                guard var stream = streams[id] else { continue }
                if stream.sendWindow.shiftInitial(by: windowDelta) == .overflow {
                    throw .connection(
                        .flowControlError, "SETTINGS_INITIAL_WINDOW_SIZE overflowed stream window"
                    )
                }
                streams[id] = stream
            }
        }
        // Note: do NOT reset `hpackEncoder` after streams have already been encoded (would desync HPACK dynamic
        // table with peer!).
        writer.writeFrame(.settings, flags: .ack)
        flushAllStreams()
    }

    mutating func handleHeaders(
        header: HTTP2FrameHeader,
        payload: [UInt8],
        into events: inout [Event]
    ) throws(HTTP2Error) {
        guard header.streamID != .connection else {
            throw .connection(.protocolError, "HEADERS on stream 0")
        }
        let fragment = try HTTP2HeadersFrame.fieldBlockFragment(payload, flags: header.flags)
        let outcome = try headerAccumulator.begin(
            streamID: header.streamID,
            fragment: fragment,
            endHeaders: header.flags.contains(.endHeaders)
        )
        if case .complete(let streamID, let block) = outcome {
            try finishHeaderBlock(
                streamID: streamID,
                block: block,
                endStream: header.flags.contains(.endStream),
                into: &events
            )
        }
        else if header.flags.contains(.endStream), var stream = streams[header.streamID] {
            stream.remoteClosed = true
            streams[header.streamID] = stream
        }
    }

    mutating func handleContinuation(
        header: HTTP2FrameHeader,
        payload: [UInt8],
        into events: inout [Event]
    ) throws(HTTP2Error) {
        let outcome = try headerAccumulator.append(
            streamID: header.streamID,
            fragment: payload,
            endHeaders: header.flags.contains(.endHeaders)
        )
        if case .complete(let streamID, let block) = outcome {
            let endStream = streams[streamID]?.remoteClosed ?? false
            try finishHeaderBlock(
                streamID: streamID, block: block, endStream: endStream, into: &events
            )
        }
    }

    // swiftlint:disable:next cyclomatic_complexity
    mutating func finishHeaderBlock(
        streamID: HTTP2StreamID,
        block: [UInt8],
        endStream: Bool,
        into events: inout [Event]
    ) throws(HTTP2Error) {
        let decoded: [HPACKField]
        do {
            decoded =
                try block.withUnsafeBytes { raw -> Result<[HPACKField], HPACKError> in
                    Result { () throws(HPACKError) in try hpackDecoder.decode(unsafe raw.bytes) }
                }
                .get()
        }
        catch {
            throw .connection(.compressionError, "HPACK decode failed: \(error)")
        }
        guard var stream = streams[streamID] else {
            return
        }

        if stream.receivedFinalHeaders {
            // Trailing headers (RFC 9113 §8.1): must carry END_STREAM and no pseudo-headers
            guard endStream else {
                throw .stream(streamID, .protocolError, "trailers without END_STREAM")
            }
            var trailers = HTTPFields()
            for field in decoded {
                guard !field.name.hasPrefix(":") else {
                    throw .stream(streamID, .protocolError, "pseudo-header in trailers")
                }
                if let f = HTTPField(name: field.name, value: field.value) {
                    trailers.append(f)
                }
            }
            events.append(.responseTrailers(streamID: streamID, headers: trailers))
        }
        else {
            var statusCode: Int?
            var sawRegular = false
            var headers = HTTPFields()
            for field in decoded {
                if field.name.hasPrefix(":") {
                    guard !sawRegular, field.name == ":status", statusCode == nil,
                        field.value.count == 3, let code = Int(field.value),
                        (100 ... 599).contains(code)
                    else {
                        throw .stream(
                            streamID, .protocolError, "invalid response pseudo-header \(field.name)"
                        )
                    }
                    statusCode = code
                }
                else {
                    sawRegular = true
                    if let f = HTTPField(name: field.name, value: field.value) {
                        headers.append(f)
                    }
                }
            }
            guard let code = statusCode else {
                throw .stream(streamID, .protocolError, "missing :status pseudo-header")
            }
            guard let status = HTTPStatus(code: code) else {
                throw .stream(streamID, .protocolError, "invalid status code \(code)")
            }
            if code < 200 {
                events.append(.informational(streamID: streamID, status: status, headers: headers))
            }
            else {
                stream.receivedFinalHeaders = true
                events.append(.responseHead(streamID: streamID, status: status, headers: headers))
            }
        }

        if endStream {
            stream.remoteClosed = true
            events.append(.responseEnd(streamID: streamID))
            if stream.localClosed {
                streams.removeValue(forKey: streamID)
                streamOrder.removeAll { $0 == streamID }
            }
            else {
                streams[streamID] = stream
            }
        }
        else {
            streams[streamID] = stream
        }
    }

    mutating func handleData(
        header: HTTP2FrameHeader,
        payload: ArraySlice<UInt8>,
        into events: inout [Event]
    ) throws(HTTP2Error) {
        guard header.streamID != .connection else {
            throw .connection(.protocolError, "DATA on stream 0")
        }
        let wireLen = payload.count
        if wireLen > 0 {
            connectionReceiveUnacked += wireLen
            if connectionReceiveUnacked >= Self.connectionReceiveTargetWindow / 2 {
                writer.writeWindowUpdate(.connection, increment: connectionReceiveUnacked)
                connectionReceiveUnacked = 0
            }
        }
        let (start, end) = try Self.dataBounds(
            payload: payload,
            padded: header.flags.contains(.padded)
        )
        guard var stream = streams[header.streamID] else {
            return
        }
        if end > start {
            events.append(
                .responseData(streamID: header.streamID, bytes: Array(payload[start ..< end]))
            )
        }
        else if !header.flags.contains(.endStream) {
            // RFC 9113 §6.1 / CVE-2019-9518: empty non-END_STREAM DATA frames are a flood vector.
            try chargeControlFrame()
        }
        if wireLen > 0, !header.flags.contains(.endStream) {
            stream.receiveUnacked += wireLen
            if stream.receiveUnacked >= Self.streamReceiveTargetWindow / 2 {
                writer.writeWindowUpdate(header.streamID, increment: stream.receiveUnacked)
                stream.receiveUnacked = 0
            }
        }
        if header.flags.contains(.endStream) {
            stream.remoteClosed = true
            events.append(.responseEnd(streamID: header.streamID))
            if stream.localClosed {
                streams.removeValue(forKey: header.streamID)
                streamOrder.removeAll { $0 == header.streamID }
            }
            else {
                streams[header.streamID] = stream
            }
        }
        else {
            streams[header.streamID] = stream
        }
    }

    /// Returns the unpadded slice bounds of a DATA payload, or throws PROTOCOL_ERROR on bad padding.
    private static func dataBounds(
        payload: ArraySlice<UInt8>,
        padded: Bool
    ) throws(HTTP2Error) -> (start: Int, end: Int) {
        let base = payload.startIndex
        guard padded else {
            return (base, payload.endIndex)
        }
        guard let padLen = payload.first else {
            throw .connection(.protocolError, "PADDED DATA missing pad length")
        }
        let end = payload.endIndex - Int(padLen)
        guard end >= base + 1 else {
            throw .connection(.protocolError, "DATA padding exceeds payload")
        }
        return (base + 1, end)
    }

    mutating func handleWindowUpdate(
        header: HTTP2FrameHeader, payload: [UInt8]
    ) throws(HTTP2Error) {
        guard payload.count == 4 else {
            throw .connection(.frameSizeError, "WINDOW_UPDATE payload must be 4 octets")
        }
        let increment = Int(
            ((UInt32(payload[0]) << 24) | (UInt32(payload[1]) << 16) | (UInt32(payload[2]) << 8)
                | UInt32(payload[3]))
                & 0x7FFF_FFFF
        )
        if header.streamID == .connection {
            switch connectionSendWindow.increase(by: increment) {
                case .applied:
                    flushAllStreams()
                case .zeroIncrement:
                    throw .connection(.protocolError, "connection WINDOW_UPDATE increment 0")
                case .overflow:
                    throw .connection(.flowControlError, "connection send window overflow")
            }
        }
        else if var stream = streams[header.streamID] {
            switch stream.sendWindow.increase(by: increment) {
                case .applied:
                    flushStreamData(streamID: header.streamID, stream: &stream)
                    streams[header.streamID] = stream
                case .zeroIncrement:
                    writer.writeRstStream(header.streamID, code: .protocolError)
                case .overflow:
                    writer.writeRstStream(header.streamID, code: .flowControlError)
            }
        }
    }
}
