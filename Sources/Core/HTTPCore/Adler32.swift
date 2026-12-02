//
//  Adler32.swift
//  HTTPCore
//
//  RFC 1950 §9 — the checksum a zlib stream carries in its 4-octet trailer, and therefore the only
//  integrity check a zlib-wrapped `Content-Encoding: deflate` body has (gzip has CRC-32 instead; see
//  CRC32.swift). Delegates contiguous inputs to `AemiKernels.adler32Update` (NEON / AVX2 / SSSE3,
//  ~21.4 GB/s on Apple Silicon).
//

internal import AemiKernels

/// The Adler-32 checksum used by zlib (RFC 1950 §9).
public enum Adler32 {
    /// The modulus — the largest prime below 65536 (RFC 1950 §9).
    private static let modulus: UInt32 = 65_521

    /// The Adler-32 of `bytes` (RFC 1950 §9).
    ///
    /// The checksum of the empty input is `1`, and of `"Wikipedia"` is `0x11E60398`. Contiguous input
    /// takes the SIMD kernel path; a non-contiguous sequence reduces per octet.
    public static func checksum<Bytes: Sequence>(_ bytes: Bytes) -> UInt32
    where Bytes.Element == UInt8 {
        if let result = bytes.withContiguousStorageIfAvailable({ buffer -> UInt32 in
            guard let base = buffer.baseAddress, !buffer.isEmpty else {
                return 1
            }
            return unsafe AemiKernels.adler32Update(1, base: base, count: buffer.count)
        }) {
            return result
        }
        var low: UInt32 = 1
        var high: UInt32 = 0
        for byte in bytes {
            low = (low &+ UInt32(byte)) % modulus
            high = (high &+ low) % modulus
        }
        return high << 16 | low
    }
}
