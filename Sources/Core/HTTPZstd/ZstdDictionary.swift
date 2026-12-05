//
//  ZstdDictionary.swift
//  HTTPZstd
//
//  Immutable, thread-safe trained Zstandard dictionaries (RFC 8878 §5) backed by `CHTTPZstd`'s
//  vendored libzstd (`ZSTD_CDict` / `ZSTD_DDict` / `ZDICT_trainFromBuffer`). Compressing small,
//  structurally similar payloads (JSON/DocC sections, database blobs, telemetry records) with a
//  shared trained dictionary typically cuts stored size by 20–50% vs raw Zstandard frames.
//

internal import CHTTPZstd

/// Immutable, thread-safe digested Zstandard dictionary for compressing and decompressing small payloads.
///
/// SAFETY: Both `ZSTD_CDict` and `ZSTD_DDict` are immutable read-only tables safe for concurrent use across threads.
public final class ZstdDictionary: @unchecked Sendable {
    /// Raw trained dictionary bytes (persistable in a DB metadata table or sidecar file).
    public let bytes: [UInt8]
    /// Compression level the internal `ZSTD_CDict` was digested at.
    public let level: Int
    private let cdictAddress: UInt
    private let ddictAddress: UInt

    /// Digests raw `bytes` into immutable `ZSTD_CDict` (at `level`) and `ZSTD_DDict` tables.
    public init(bytes: [UInt8], level: Int = Zstd.defaultLevel) throws(ZstdError) {
        guard !bytes.isEmpty, Zstd.levels.contains(level) else {
            throw .invalidLevel(level)
        }
        let cd: OpaquePointer? = bytes.withUnsafeBufferPointer { buf in
            guard let base = buf.baseAddress else {
                return nil
            }
            return unsafe chttpzstd_cdict_create(base, buf.count, Int32(level))
        }
        guard let cd = unsafe cd else { throw .corrupt }
        let dd: OpaquePointer? = bytes.withUnsafeBufferPointer { buf in
            guard let base = buf.baseAddress else {
                return nil
            }
            return unsafe chttpzstd_ddict_create(base, buf.count)
        }
        guard let dd = unsafe dd else {
            unsafe chttpzstd_cdict_free(cd)
            throw .corrupt
        }
        self.bytes = bytes
        self.level = level
        self.cdictAddress = UInt(bitPattern: Int(bitPattern: cd))
        self.ddictAddress = UInt(bitPattern: Int(bitPattern: dd))
    }

    deinit {
        if let cd = unsafe OpaquePointer(bitPattern: cdictAddress) {
            unsafe chttpzstd_cdict_free(cd)
        }
        if let dd = unsafe OpaquePointer(bitPattern: ddictAddress) {
            unsafe chttpzstd_ddict_free(dd)
        }
    }

    /// Trains a Zstandard dictionary of up to `capacity` bytes (default 112 KiB) from `samples`.
    public static func train(
        from samples: [[UInt8]],
        capacity: Int = 112_640,
        level: Int = Zstd.defaultLevel
    ) throws(ZstdError) -> ZstdDictionary {
        guard capacity >= 256, !samples.isEmpty else { throw .corrupt }
        let total = samples.reduce(0) { $0 + $1.count }
        guard total > 0 else { throw .corrupt }
        var contiguous: [UInt8] = []
        contiguous.reserveCapacity(total)
        var sizes: [Int] = []
        sizes.reserveCapacity(samples.count)
        for sample in samples where !sample.isEmpty {
            contiguous.append(contentsOf: sample)
            sizes.append(sample.count)
        }
        guard !sizes.isEmpty else { throw .corrupt }
        var dst = [UInt8](repeating: 0, count: capacity)
        let written: Int = dst.withUnsafeMutableBufferPointer { dBuf in
            contiguous.withUnsafeBufferPointer { sBuf in
                sizes.withUnsafeBufferPointer { szBuf in
                    guard let dBase = dBuf.baseAddress, let sBase = sBuf.baseAddress,
                        let szBase = szBuf.baseAddress
                    else {
                        return Int(CHTTPZSTD_ERROR_PARAMETER)
                    }
                    return unsafe chttpzstd_train_dict(
                        dBase,
                        capacity,
                        sBase,
                        szBase,
                        UInt32(sizes.count)
                    )
                }
            }
        }
        guard written > 0 else { throw .corrupt }
        return try ZstdDictionary(bytes: Array(dst[..<written]), level: level)
    }

    /// Compresses `input` in one shot using this dictionary.
    public func compress(_ input: [UInt8]) throws(ZstdError) -> [UInt8] {
        let bound = Int(chttpzstd_compress_bound(input.count))
        guard bound > 0 else { throw .corrupt }
        let compressor = try Zstd.compressors.take(level) { lvl throws(ZstdError) in
            try ZstdCompressor(level: lvl)
        }
        defer {
            compressor.context.reset()
            Zstd.compressors.give(level, compressor)
        }
        var out = [UInt8](repeating: 0, count: bound)
        let cd = unsafe OpaquePointer(bitPattern: cdictAddress)
        let written: Int = input.withUnsafeBufferPointer { srcBuf in
            out.withUnsafeMutableBufferPointer { dstBuf in
                guard let dstBase = dstBuf.baseAddress else {
                    return Int(CHTTPZSTD_ERROR_PARAMETER)
                }
                return unsafe chttpzstd_compress_using_cdict(
                    compressor.context.pointer,
                    cd,
                    srcBuf.baseAddress,
                    srcBuf.count,
                    dstBase,
                    dstBuf.count
                )
            }
        }
        guard written >= 0 else { throw .corrupt }
        return Array(out[..<written])
    }

    /// Decompresses `input` using this dictionary, enforcing `maxOutputSize`.
    public func decompress(_ input: [UInt8], maxOutputSize: Int) throws(ZstdError) -> [UInt8] {
        guard maxOutputSize >= 0 else { throw .outputLimitExceeded }
        let declared = input.withUnsafeBufferPointer { buf in
            unsafe chttpzstd_frame_content_size(buf.baseAddress, buf.count)
        }
        if declared == UInt64.max - 1 { throw .corrupt }
        let targetSize: Int
        if declared == UInt64.max {
            targetSize = maxOutputSize
        }
        else {
            guard declared <= UInt64(maxOutputSize) else { throw .outputLimitExceeded }
            targetSize = Int(declared)
        }
        let windowLogMax = Zstd.windowLog(for: maxOutputSize)
        let decompressor = try Zstd.decompressors.take(windowLogMax) { log throws(ZstdError) in
            try ZstdDecompressor(windowLogMax: log)
        }
        defer {
            decompressor.context.reset()
            Zstd.decompressors.give(windowLogMax, decompressor)
        }
        var out = [UInt8](repeating: 0, count: max(1, targetSize))
        let dd = unsafe OpaquePointer(bitPattern: ddictAddress)
        let written: Int = input.withUnsafeBufferPointer { srcBuf in
            out.withUnsafeMutableBufferPointer { dstBuf in
                guard let srcBase = srcBuf.baseAddress, let dstBase = dstBuf.baseAddress else {
                    return Int(CHTTPZSTD_ERROR_PARAMETER)
                }
                return unsafe chttpzstd_decompress_using_ddict(
                    decompressor.context.pointer,
                    dd,
                    srcBase,
                    srcBuf.count,
                    dstBase,
                    targetSize
                )
            }
        }
        if written < 0 {
            switch Int32(written) {
                case CHTTPZSTD_ERROR_WINDOW_TOO_LARGE:
                    throw .windowTooLarge
                default:
                    throw .corrupt
            }
        }
        return Array(out[..<written])
    }
}

extension Zstd {
    /// Returns the dictionary ID recorded in a Zstandard frame header, or `0` if the frame uses no dictionary.
    public static func frameDictionaryID(_ bytes: [UInt8]) -> UInt32 {
        guard isFrame(bytes) else {
            return 0
        }
        return bytes.withUnsafeBufferPointer { buf in
            guard let base = buf.baseAddress else {
                return 0
            }
            return unsafe chttpzstd_frame_dict_id(base, buf.count)
        }
    }
}
