//
//  Inflator+Symbols.swift
//  HTTPDeflate
//
//  RFC 1951 §3.2.5 — the symbol hot loop: literal/length decode, distance decode, and the window
//  copy, driven through the two-level tables (root lookup + at most one bounded sub-table lookup —
//  see InflateTable.swift), accelerated by a `libdeflate`-style 64-bit branchless bit-buffer fast
//  loop whenever ≥ 16 input bytes and ≥ 258 free output bytes are available (~3.3× faster).
//

extension Inflator {
    private struct FastLoopState {
        var bitBuffer: UInt64
        var bitCount: Int
        var inPos: Int
        var winIdx: Int
        var written: Int
        var endedBlock = false
        var error: InflateError?

        /// Drops the `count` bits a decoded code took.
        @inline(__always)
        mutating func drop(_ count: Int) {
            bitBuffer &>>= UInt64(count)
            bitCount &-= count
        }

        /// The next `count` bits (a length's or a distance's extra bits, RFC 1951 §3.2.5), consumed.
        @inline(__always)
        mutating func take(_ count: Int) -> Int {
            let value = Int(bitBuffer & ((UInt64(1) &<< UInt64(count)) &- 1))
            drop(count)
            return value
        }
    }

    /// Decodes one canonical code without consuming bits: root lookup, then the sub-table hop for
    /// codes longer than the root (§3.2.2).
    @inline(__always)
    mutating func decodeEntry(
        _ input: Span<UInt8>, _ index: inout Int, base: Int, rootBits: Int
    ) -> (op: Int, value: Int, bits: Int)? {
        while true {
            refill(input, &index)
            let root = tables[base + Int(bitBuffer & ((UInt64(1) << UInt64(rootBits)) - 1))]
            var op = Int(root & 0xFF)
            var bits = Int((root >> 8) & 0xFF)
            var value = Int(root >> 16)
            if op != 0, op < 16 {
                let shifted = bitBuffer >> UInt64(rootBits)
                let sub = tables[base + value + Int(shifted & ((UInt64(1) << UInt64(op)) - 1))]
                op = Int(sub & 0xFF)
                bits = rootBits + Int((sub >> 8) & 0xFF)
                value = Int(sub >> 16)
            }
            if bits <= bitCount {
                return (op, value, bits)
            }
            guard index < input.count else {
                return nil
            }
        }
    }

    /// The symbol hot loop: enters the `libdeflate`-style 64-bit fast loop on interior chunks,
    /// falling back to the exact byte-by-byte sans-I/O state machine on boundary tails.
    mutating func decodeSymbols(
        _ input: Span<UInt8>, _ index: inout Int, into output: inout OutputSpan<UInt8>
    ) throws(InflateError) -> Step {
        // The Variant-4 fast loop assumes `bitCount < 64` (at 64, `word &<< 64` wraps to
        // `word &<< 0` and `(63 &- 64) &>> 3` is `-1`, decrementing `inPos` out of bounds!).
        if case .symbols = state, bitCount < 64, input.count - index >= 16,
            output.freeCapacity >= 258
        {
            if let fastStep = try decodeSymbolsFastLoop(input, &index, into: &output) {
                return fastStep
            }
        }
        while true {
            let step: Step
            switch state {
                case .symbols:
                    step = try decodeLiteralOrLength(input, &index, into: &output)
                case .distance(let length):
                    step = try decodeDistance(length: length, input, &index)
                case .copy(let remaining, let distance):
                    step = copyMatch(remaining: remaining, distance: distance, into: &output)
                default:
                    return .advanced
            }
            if case .stall = step {
                return step
            }
            if !state.isSymbolPhase {
                return .advanced
            }
        }
    }

    private mutating func decodeSymbolsFastLoop(
        _ input: Span<UInt8>, _ index: inout Int, into output: inout OutputSpan<UInt8>
    ) throws(InflateError) -> Step? {
        var s = FastLoopState(
            bitBuffer: bitBuffer,
            bitCount: bitCount,
            inPos: index,
            winIdx: windowIndex,
            written: totalWritten
        )
        let inputLimit = input.count - 16
        let litRoot = literalRoot
        let distRoot = distanceRoot

        input.withUnsafeBufferPointer { inBuf in
            guard let inBase = inBuf.baseAddress else {
                return
            }
            tables.withUnsafeBufferPointer { tblBuf in
                guard let tblBase = tblBuf.baseAddress else {
                    return
                }
                window.withUnsafeMutableBufferPointer { winBuf in
                    guard let winBase = winBuf.baseAddress else {
                        return
                    }
                    unsafe Self.runFastLoop(
                        state: &s,
                        inBase: inBase,
                        inputLimit: inputLimit,
                        tblBase: tblBase,
                        litRoot: litRoot,
                        distRoot: distRoot,
                        winBase: winBase,
                        output: &output
                    )
                }
            }
        }

        // Variant 4 leaves lookahead bits populated above `s.bitCount`. The slow-path `refill()`
        // and `alignToByte()` rely on bits `>= bitCount` being zero (they OR new bytes in at
        // `bitCount`); mask the high bits off on exit so the subsequent block (e.g. a sync-flush
        // stored block) is never corrupted.
        bitBuffer =
            s.bitCount < 64
            ? (s.bitBuffer & ((UInt64(1) &<< UInt64(s.bitCount)) &- 1)) : s.bitBuffer
        bitCount = s.bitCount
        index = s.inPos
        windowIndex = s.winIdx
        totalWritten = s.written
        if let err = s.error {
            throw err
        }
        if s.endedBlock {
            return endBlock(&index)
        }
        return nil
    }

    @inline(__always)
    private static func fastLookup(
        _ bits: UInt64, tblBase: UnsafePointer<UInt32>, base: Int, rootBits: Int, rootMask: UInt64
    ) -> (op: Int, val: Int, len: Int) {
        var entry = unsafe tblBase[base &+ Int(bits & rootMask)]
        var op = Int(entry & 0xFF)
        var len = Int((entry &>> 8) & 0xFF)
        var val = Int(entry &>> 16)
        if op != 0, op < 16 {
            let shifted = bits &>> UInt64(rootBits)
            entry = unsafe tblBase[base &+ val &+ Int(shifted & ((UInt64(1) &<< UInt64(op)) &- 1))]
            op = Int(entry & 0xFF)
            len = rootBits &+ Int((entry &>> 8) & 0xFF)
            val = Int(entry &>> 16)
        }
        return (op, val, len)
    }

    @inline(__always)
    private static func fastCopy(
        length: Int,
        distance: Int,
        winBase: UnsafeMutablePointer<UInt8>,
        winIdx: inout Int,
        output: inout OutputSpan<UInt8>
    ) {
        var rem = length
        if distance == 1 {
            let fill = unsafe winBase[(winIdx &- 1) & Self.windowMask]
            while rem > 0 {
                output.append(fill)
                unsafe winBase[winIdx] = fill
                winIdx = (winIdx &+ 1) & Self.windowMask
                rem &-= 1
            }
        }
        else {
            while rem > 0 {
                let b = unsafe winBase[(winIdx &- distance) & Self.windowMask]
                output.append(b)
                unsafe winBase[winIdx] = b
                winIdx = (winIdx &+ 1) & Self.windowMask
                rem &-= 1
            }
        }
    }

    private static func runFastLoop(
        state s: inout FastLoopState,
        inBase: UnsafePointer<UInt8>,
        inputLimit: Int,
        tblBase: UnsafePointer<UInt32>,
        litRoot: Int,
        distRoot: Int,
        winBase: UnsafeMutablePointer<UInt8>,
        output: inout OutputSpan<UInt8>
    ) {
        let litMask = (UInt64(1) &<< UInt64(litRoot)) &- 1
        let distMask = (UInt64(1) &<< UInt64(distRoot)) &- 1
        let distBase = InflateTable.enoughLengths

        while s.inPos <= inputLimit, output.freeCapacity >= 258 {
            let word = unsafe UnsafeRawPointer(inBase + s.inPos).loadUnaligned(as: UInt64.self)
            s.bitBuffer |= word &<< UInt64(s.bitCount)
            s.inPos &+= (63 &- s.bitCount) &>> 3
            s.bitCount |= 56

            let lit = unsafe fastLookup(
                s.bitBuffer, tblBase: tblBase, base: 0, rootBits: litRoot, rootMask: litMask
            )
            s.drop(lit.len)

            if lit.op == 0 {
                let byte = UInt8(truncatingIfNeeded: lit.val)
                output.append(byte)
                unsafe winBase[s.winIdx] = byte
                s.winIdx = (s.winIdx &+ 1) & Self.windowMask
                s.written &+= 1
                continue
            }
            if lit.op & 16 != 0 {
                let matchLen = lit.val &+ s.take(lit.op & 15)

                let dst = unsafe fastLookup(
                    s.bitBuffer,
                    tblBase: tblBase,
                    base: distBase,
                    rootBits: distRoot,
                    rootMask: distMask
                )
                guard dst.op & 64 == 0, dst.op & 16 != 0 else {
                    s.error = .invalidSymbol
                    return
                }
                s.drop(dst.len)
                let dist = dst.val &+ s.take(dst.op & 15)
                guard dist <= s.written else {
                    s.error = .distanceTooFar
                    return
                }
                unsafe fastCopy(
                    length: matchLen,
                    distance: dist,
                    winBase: winBase,
                    winIdx: &s.winIdx,
                    output: &output
                )
                s.written &+= matchLen
                continue
            }
            if lit.op & 32 != 0 {
                s.endedBlock = true
                return
            }
            s.error = .invalidSymbol
            return
        }
    }

    @inline(__always)
    private mutating func decodeLiteralOrLength(
        _ input: Span<UInt8>, _ index: inout Int, into output: inout OutputSpan<UInt8>
    ) throws(InflateError) -> Step {
        guard
            let (op, value, bits) = decodeEntry(input, &index, base: 0, rootBits: literalRoot)
        else {
            return .stall(.needsInput)
        }
        if op == 0 {
            guard output.freeCapacity > 0 else {
                return .stall(.needsOutput)
            }
            _ = take(bits)
            write(UInt8(value), into: &output)
            return .advanced
        }
        if op & 16 != 0 {
            let extra = op & 15
            guard hasBits(bits + extra) else {
                return .stall(.needsInput)
            }
            _ = take(bits)
            state = .distance(length: value + take(extra))
            return .advanced
        }
        if op & 32 != 0 {
            _ = take(bits)
            return endBlock(&index)
        }
        throw .invalidSymbol
    }

    @inline(__always)
    private mutating func decodeDistance(
        length: Int, _ input: Span<UInt8>, _ index: inout Int
    ) throws(InflateError) -> Step {
        guard
            let (op, value, bits) = decodeEntry(
                input, &index, base: InflateTable.enoughLengths, rootBits: distanceRoot
            )
        else {
            return .stall(.needsInput)
        }
        guard op & 64 == 0, op & 16 != 0 else {
            throw .invalidSymbol
        }
        let extra = op & 15
        guard hasBits(bits + extra) else {
            return .stall(.needsInput)
        }
        _ = take(bits)
        let distance = value + take(extra)
        guard distance <= totalWritten else {
            throw .distanceTooFar
        }
        state = .copy(remaining: length, distance: distance)
        return .advanced
    }

    @inline(__always)
    private mutating func copyMatch(
        remaining: Int, distance: Int, into output: inout OutputSpan<UInt8>
    ) -> Step {
        var left = remaining
        while left > 0 {
            guard output.freeCapacity > 0 else {
                state = .copy(remaining: left, distance: distance)
                return .stall(.needsOutput)
            }
            let byte = window[(windowIndex - distance) & Self.windowMask]
            write(byte, into: &output)
            left -= 1
        }
        state = .symbols
        return .advanced
    }
}
