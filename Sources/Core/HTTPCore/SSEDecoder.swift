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
        try feed(chunk[...], into: &events)
    }

    /// Feeds one byte slice, appending completed events into `events`.
    public mutating func feed(
        _ chunk: ArraySlice<UInt8>,
        into events: inout [DecodedSSEEvent]
    ) throws(SSEError) {
        var start = chunk.startIndex
        var index = chunk.startIndex
        let end = chunk.endIndex
        if pendingLineFeed, index < end {
            pendingLineFeed = false
            if chunk[index] == 0x0A {
                start = index + 1
                index = start
            }
        }
        while index < end {
            let byte = chunk[index]
            if byte == 0x0A || byte == 0x0D {
                try endLine(chunk[start ..< index], into: &events)
                if byte == 0x0D {
                    if index + 1 < end {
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
        guard start < end else { return }
        guard carry.count + (end - start) + data.count <= limits.maximumEventBytes else {
            throw .eventTooLarge(limit: limits.maximumEventBytes)
        }
        carry.append(contentsOf: chunk[start ..< end])
    }

    /// Feeds one borrowed byte span, appending completed events into `events`.
    @available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
    public mutating func feed(
        _ chunk: Span<UInt8>,
        into events: inout [DecodedSSEEvent]
    ) throws(SSEError) {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(chunk.count)
        for index in 0 ..< chunk.count { bytes.append(chunk[index]) }
        try feed(bytes[...], into: &events)
    }

    /// Reports whether the stream ended between events or mid-event.
    public func finish() -> Ending {
        carry.isEmpty && !hasData ? .complete : .unterminatedEvent
    }

    private mutating func endLine(
        _ tail: ArraySlice<UInt8>,
        into events: inout [DecodedSSEEvent]
    ) throws(SSEError) {
        if carry.isEmpty {
            try process(tail, into: &events)
            return
        }
        carry.append(contentsOf: tail)
        let line = carry
        carry.removeAll(keepingCapacity: true)
        try process(line[...], into: &events)
    }

    private mutating func process(
        _ raw: ArraySlice<UInt8>,
        into events: inout [DecodedSSEEvent]
    ) throws(SSEError) {
        guard raw.count + data.count <= limits.maximumEventBytes else {
            throw .eventTooLarge(limit: limits.maximumEventBytes)
        }
        var line = raw
        if atStart {
            atStart = false
            let i0 = line.startIndex
            if line.count >= 3, line[i0] == 0xEF, line[i0 + 1] == 0xBB, line[i0 + 2] == 0xBF {
                line = line[(i0 + 3)...]
            }
        }
        if line.isEmpty {
            dispatch(into: &events)
            return
        }
        var colon = line.startIndex
        while colon < line.endIndex, line[colon] != 0x3A { colon += 1 }
        let field = line[line.startIndex ..< colon]
        var valueStart = Swift.min(colon + 1, line.endIndex)
        if valueStart < line.endIndex, line[valueStart] == 0x20 { valueStart += 1 }
        let value = line[valueStart ..< line.endIndex]
        if field.elementsEqual(Self.dataField) {
            data.append(contentsOf: value)
            data.append(0x0A)
            hasData = true
        }
        else if field.elementsEqual(Self.eventField) {
            name.removeAll(keepingCapacity: true)
            name.append(contentsOf: value)
        }
        else if field.elementsEqual(Self.idField) {
            remember(id: value)
        }
        else if field.elementsEqual(Self.retryField) {
            remember(retry: value)
        }
    }

    private mutating func remember(id value: ArraySlice<UInt8>) {
        guard !value.contains(0) else { return }
        lastEventID = String(decoding: value, as: UTF8.self)
    }

    private mutating func remember(retry value: ArraySlice<UInt8>) {
        guard !value.isEmpty, value.count <= 9 else { return }
        var milliseconds = 0
        for byte in value {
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

    private static let dataField = Array("data".utf8)
    private static let eventField = Array("event".utf8)
    private static let idField = Array("id".utf8)
    private static let retryField = Array("retry".utf8)
}
