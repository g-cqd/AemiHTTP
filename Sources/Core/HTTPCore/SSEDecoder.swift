//
//  SSEDecoder.swift
//  HTTPCore
//
//  Incremental WHATWG Server-Sent Events decoder with strict per-line and per-event byte ceilings.
//  Foundation-free; examines every byte once, carrying only lines split across chunks.
//

/// One decoded Server-Sent Event.
public struct DecodedSSEEvent: Sendable, Equatable {
    /// Event type (`"message"` when no `event:` field was sent).
    public var name: String
    /// Decoded UTF-8 `data:` payload.
    public var data: [UInt8]

    /// Creates a decoded SSE event.
    public init(name: String = "message", data: [UInt8]) {
        self.name = name
        self.data = data
    }
}

/// Errors raised while decoding an SSE stream.
public enum SSEError: Error, Sendable, Equatable {
    case eventTooLarge(limit: Int)
}

/// Incremental WHATWG Server-Sent Events decoder with strict per-line and per-event byte ceilings.
public struct SSEDecoder: Sendable {
    /// Ceilings keeping hostile or runaway streams bounded in memory.
    public struct Limits: Sendable, Equatable {
        /// Maximum bytes allowed for any single line or accumulated event.
        public var maximumEventBytes: Int

        /// Creates decoder limits.
        public init(maximumEventBytes: Int) { self.maximumEventBytes = maximumEventBytes }

        /// 8 MiB: well above normal events, low enough to bound hostile streams.
        public static let standard = Limits(maximumEventBytes: 8 << 20)
    }

    /// Whether the stream terminated cleanly between events.
    public enum Ending: Sendable, Equatable {
        case complete
        case unterminatedEvent
    }

    private let limits: Limits
    /// Last accepted `id:` value (excluding values containing NUL).
    public private(set) var lastEventID: String?
    /// Last accepted `retry:` reconnect delay.
    public private(set) var retry: Duration?
    private var carry: [UInt8] = []
    private var name: [UInt8] = []
    private var data: [UInt8] = []
    private var hasData = false
    private var pendingLineFeed = false
    private var atStart = true

    /// Creates a decoder at the start of an SSE stream.
    public init(limits: Limits = .standard) { self.limits = limits }

    /// Feeds one byte chunk, appending completed events into `events`.
    public mutating func feed(
        _ chunk: [UInt8],
        into events: inout [DecodedSSEEvent]
    ) throws(SSEError) {
        try feed(chunk.span, into: &events)
    }

    /// Feeds one byte slice, appending completed events into `events`.
    public mutating func feed(
        _ chunk: ArraySlice<UInt8>,
        into events: inout [DecodedSSEEvent]
    ) throws(SSEError) {
        try feed(chunk.span, into: &events)
    }

    /// Feeds one borrowed byte span, appending completed events into `events`.
    public mutating func feed(
        _ chunk: Span<UInt8>,
        into events: inout [DecodedSSEEvent]
    ) throws(SSEError) {
        var start = 0
        var index = 0
        if pendingLineFeed, chunk.count > 0 {
            pendingLineFeed = false
            if chunk[0] == 0x0A { (start, index) = (1, 1) }
        }
        while index < chunk.count {
            let byte = chunk[index]
            if byte == 0x0A || byte == 0x0D {
                try endLine(chunk.extracting(start ..< index), into: &events)
                if byte == 0x0D {
                    if index + 1 < chunk.count {
                        if chunk[index + 1] == 0x0A { index += 1 }
                    }
                    else {
                        pendingLineFeed = true
                    }
                }
                start = index + 1
            }
            index += 1
        }
        guard start < chunk.count else { return }
        guard carry.count + (chunk.count - start) + data.count <= limits.maximumEventBytes else {
            throw .eventTooLarge(limit: limits.maximumEventBytes)
        }
        append(chunk.extracting(start ..< chunk.count), to: &carry)
    }

    /// Reports whether the stream ended between events or mid-event.
    public func finish() -> Ending {
        carry.isEmpty && !hasData ? .complete : .unterminatedEvent
    }

    private mutating func endLine(
        _ tail: Span<UInt8>,
        into events: inout [DecodedSSEEvent]
    ) throws(SSEError) {
        if carry.isEmpty {
            try process(tail, into: &events)
            return
        }
        append(tail, to: &carry)
        let line = carry
        carry.removeAll(keepingCapacity: true)
        try process(line.span, into: &events)
    }

    private mutating func process(
        _ raw: Span<UInt8>,
        into events: inout [DecodedSSEEvent]
    ) throws(SSEError) {
        guard raw.count + data.count <= limits.maximumEventBytes else {
            throw .eventTooLarge(limit: limits.maximumEventBytes)
        }
        var line = raw
        if atStart {
            atStart = false
            if line.count >= 3, line[0] == 0xEF, line[1] == 0xBB, line[2] == 0xBF {
                line = line.extracting(3 ..< line.count)
            }
        }
        if line.isEmpty {
            dispatch(into: &events)
            return
        }
        var colon = 0
        while colon < line.count, line[colon] != 0x3A { colon += 1 }
        let field = line.extracting(0 ..< colon)
        var valueStart = Swift.min(colon + 1, line.count)
        if valueStart < line.count, line[valueStart] == 0x20 { valueStart += 1 }
        let value = line.extracting(valueStart ..< line.count)
        if matches(field, Self.dataField) {
            append(value, to: &data)
            data.append(0x0A)
            hasData = true
        }
        else if matches(field, Self.eventField) {
            name.removeAll(keepingCapacity: true)
            append(value, to: &name)
        }
        else if matches(field, Self.idField) {
            remember(id: value)
        }
        else if matches(field, Self.retryField) {
            remember(retry: value)
        }
    }

    private mutating func remember(id value: Span<UInt8>) {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(value.count)
        for index in 0 ..< value.count {
            let byte = value[index]
            if byte == 0 { return }
            bytes.append(byte)
        }
        lastEventID = String(decoding: bytes, as: UTF8.self)
    }

    private mutating func remember(retry value: Span<UInt8>) {
        guard !value.isEmpty, value.count <= 9 else { return }
        var milliseconds = 0
        for offset in 0 ..< value.count {
            let byte = value[offset]
            guard byte >= 0x30, byte <= 0x39 else { return }
            milliseconds = milliseconds * 10 + Int(byte - 0x30)
        }
        retry = .milliseconds(milliseconds)
    }

    private mutating func dispatch(into events: inout [DecodedSSEEvent]) {
        defer {
            name.removeAll(keepingCapacity: true)
            data.removeAll(keepingCapacity: true)
            hasData = false
        }
        guard hasData else { return }
        data.removeLast()
        let eventName = name.isEmpty ? "message" : String(decoding: name, as: UTF8.self)
        events.append(DecodedSSEEvent(name: eventName, data: data))
    }

    private func matches(_ span: Span<UInt8>, _ bytes: [UInt8]) -> Bool {
        guard span.count == bytes.count else { return false }
        for offset in 0 ..< span.count where span[offset] != bytes[offset] { return false }
        return true
    }

    private func append(_ span: Span<UInt8>, to target: inout [UInt8]) {
        target.reserveCapacity(target.count + span.count)
        for index in 0 ..< span.count { target.append(span[index]) }
    }

    private static let dataField = Array("data".utf8)
    private static let eventField = Array("event".utf8)
    private static let idField = Array("id".utf8)
    private static let retryField = Array("retry".utf8)
}
