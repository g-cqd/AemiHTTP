//
//  DeflateCompressor.swift
//  HTTPDeflate
//
//  What ``Deflator`` (raw DEFLATE, the WebSocket permessage-deflate codec) and ``GzipDeflator`` (the
//  streaming `gzip` content coding) share: a span-based `run` step, and on top of it the `[UInt8]`
//  convenience that consumes a whole input, completes any armed flush, and appends through a reused
//  16 KiB chunk so no unsafe construction leaks into the caller's target.
//

/// A streaming DEFLATE compressor driven one `run` step at a time.
public protocol DeflateCompressor {
    /// Compresses from `input[inputIndex...]` into `output` until the input is consumed, `output`
    /// is full, or `flush` is complete.
    mutating func run(
        input: Span<UInt8>,
        from inputIndex: inout Int,
        into output: inout OutputSpan<UInt8>,
        flush: DeflateFlush
    ) -> CodecProgress
}

extension DeflateCompressor {
    /// Compresses all of `input` (completing `flush`), appending the coded octets to `output`.
    ///
    /// - Parameters:
    ///   - input: The plain octets to compress, consumed entirely.
    ///   - output: The array coded octets are appended to.
    ///   - flush: The boundary to complete before returning; ``DeflateFlush/finish`` seals the
    ///     stream (for ``GzipDeflator``, the member and its trailer).
    /// - Returns: ``CodecProgress/needsInput`` (caught up), or ``CodecProgress/finished`` once a
    ///   `finish` flush sealed the stream.
    @discardableResult
    public mutating func pump(
        _ input: [UInt8],
        appendingTo output: inout [UInt8],
        flush: DeflateFlush = .none
    ) -> CodecProgress {
        var index = 0
        var chunk = [UInt8](repeating: 0, count: 16_384)
        while true {
            var progress = CodecProgress.needsInput
            let written = SpanBridge.withSpan(of: input) { inputSpan in
                SpanBridge.withOutputSpan(of: &chunk) { span in
                    progress = run(input: inputSpan, from: &index, into: &span, flush: flush)
                }
            }
            output.append(contentsOf: chunk[0 ..< written])
            if progress != .needsOutput {
                return progress
            }
        }
    }
}
