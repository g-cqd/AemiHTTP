//
//  ContentCodings.swift
//  HTTPClient
//
//  RFC 9110 §8.4 — removes the `Content-Encoding` codings a response was sent with, last-applied
//  first, under a decompressed-size bound (CWE-409) and a layer cap: `zstd` (RFC 8878, HTTPZstd),
//  `gzip` / `x-gzip` (RFC 1952) and `deflate` (RFC 1950, with the bare-RFC-1951 fallback real
//  servers send), all through the in-house, fail-closed decoders.
//

internal import HTTPDeflate
internal import HTTPZstd

#if canImport(Compression)
    internal import Compression
#endif

/// Decodes RFC 9110 §8.4 content codings.
enum ContentCodings {
    /// The `Accept-Encoding` value advertised when automatic decompression is on.
    #if canImport(Compression)
        static let acceptEncoding = "zstd, br, gzip, deflate"
    #else
        static let acceptEncoding = "zstd, gzip, deflate"
    #endif
    /// The most stacked codings decoded (RFC 9110 allows a list; real servers send one).
    static let maxLayers = 2

    /// Splits a comma-separated field value into lowercased, OWS-trimmed tokens (RFC 9110 §5.6.1).
    static func tokens(_ value: String) -> [String] {
        value.split(separator: ",")
            .compactMap { part in
                let token = trimmingOWS(part).lowercased()
                return token.isEmpty ? nil : token
            }
    }

    /// Drops leading and trailing optional whitespace (SP / HTAB, RFC 9110 §5.6.3).
    private static func trimmingOWS(_ part: Substring) -> String {
        let isOWS: (Character) -> Bool = { $0 == " " || $0 == "\t" }
        guard let first = part.firstIndex(where: { !isOWS($0) }),
            let last = part.lastIndex(where: { !isOWS($0) })
        else {
            return ""
        }
        return String(part[first ... last])
    }

    /// Removes every coding in `encodings` (in reverse application order) from `body`.
    static func decode(
        _ body: [UInt8], encodings: [String], maxOutput: Int
    ) throws(HTTPClientError) -> [UInt8] {
        let layers = encodings.flatMap(tokens).filter { $0 != "identity" }
        guard !layers.isEmpty else {
            return body
        }
        guard layers.count <= maxLayers else {
            throw .undecodableBody("too many content codings (\(layers.count))")
        }
        var current = body
        for coding in layers.reversed() where !current.isEmpty {
            current = try decodeLayer(current, coding: coding, maxOutput: maxOutput)
        }
        return current
    }

    private static func decodeLayer(
        _ input: [UInt8],
        coding: String,
        maxOutput: Int
    ) throws(HTTPClientError) -> [UInt8] {
        switch coding {
            case "zstd":
                do {
                    return try Zstd.decompress(input, maxOutputSize: maxOutput)
                }
                catch {
                    throw .undecodableBody("zstd: \(error)")
                }
            case "gzip", "x-gzip":
                return try inflate(input, formats: [.gzip], maxOutput: maxOutput)
            case "deflate":
                return try inflate(input, formats: [.zlib, .raw], maxOutput: maxOutput)
            #if canImport(Compression)
                case "br":
                    return try decodeBrotli(input, maxOutput: maxOutput)
            #endif
            default:
                throw .undecodableBody("unsupported content coding \(coding)")
        }
    }

    /// One-shot inflate under geometric destination growth, failing closed at `maxOutput`.
    private static func inflate(
        _ input: [UInt8],
        formats: [DeflateCodec.Format],
        maxOutput: Int
    ) throws(HTTPClientError) -> [UInt8] {
        for format in formats {
            var capacity = min(max(input.count * 4, 64 * 1_024), maxOutput)
            while true {
                if let output = DeflateCodec.decompress(input, format: format, capacity: capacity) {
                    return output
                }
                guard capacity < maxOutput else {
                    break
                }
                capacity = capacity <= maxOutput / 2 ? capacity * 2 : maxOutput
            }
        }
        throw .undecodableBody("deflate stream malformed or larger than \(maxOutput) octets")
    }

    #if canImport(Compression)
        /// Bounded incremental Brotli decode via Apple Compression (CWE-409).
        private static func decodeBrotli(
            _ input: [UInt8], maxOutput: Int
        ) throws(HTTPClientError) -> [UInt8] {
            guard maxOutput > 0, !input.isEmpty else {
                throw .undecodableBody("brotli stream empty or cap invalid")
            }
            var scratch = [UInt8](repeating: 0, count: min(maxOutput, 64 * 1_024))
            let decoded = input.withUnsafeBufferPointer { src in
                scratch.withUnsafeMutableBufferPointer { dst in
                    unsafe pumpBrotli(src: src, dst: dst, maxOutput: maxOutput)
                }
            }
            guard let decoded else {
                throw .undecodableBody("brotli stream malformed or larger than \(maxOutput) octets")
            }
            return decoded
        }

        private static func pumpBrotli(
            src: UnsafeBufferPointer<UInt8>,
            dst: UnsafeMutableBufferPointer<UInt8>,
            maxOutput: Int
        ) -> [UInt8]? {
            guard let sBase = src.baseAddress, let dBase = dst.baseAddress else {
                return nil
            }
            var stream = unsafe compression_stream(
                dst_ptr: dBase,
                dst_size: dst.count,
                src_ptr: sBase,
                src_size: src.count,
                state: nil
            )
            guard
                unsafe compression_stream_init(
                    &stream, COMPRESSION_STREAM_DECODE, COMPRESSION_BROTLI
                ) == COMPRESSION_STATUS_OK
            else {
                return nil
            }
            defer { unsafe compression_stream_destroy(&stream) }
            unsafe stream.src_ptr = sBase
            unsafe stream.src_size = src.count
            var out: [UInt8] = []
            out.reserveCapacity(dst.count)
            while true {
                unsafe stream.dst_ptr = dBase
                unsafe stream.dst_size = dst.count
                let status = unsafe compression_stream_process(
                    &stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue)
                )
                let produced = unsafe (dst.count - stream.dst_size)
                guard status != COMPRESSION_STATUS_ERROR, out.count <= maxOutput - produced else {
                    return nil
                }
                unsafe out.append(contentsOf: UnsafeBufferPointer(start: dBase, count: produced))
                if status == COMPRESSION_STATUS_END {
                    return out.isEmpty ? nil : out
                }
                guard produced > 0 else {
                    return nil
                }
            }
        }
    #endif
}
