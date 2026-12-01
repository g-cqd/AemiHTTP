//
//  Adler32.swift
//  HTTPDeflate
//
//  RFC 1950 §2.2 / §9 — the Adler-32 checksum the zlib envelope carries: `s2·65536 + s1` over
//  prime 65521, seeded at 1. Delegates to `AemiKernels.adler32Update` (NEON `vpadalq_u8`/`vmlal_u8`,
//  x86-64 AVX2/SSSE3, and exact scalar oracle; ~6× faster on Apple Silicon).
//

internal import AemiKernels

/// The running Adler-32 checksum of the zlib envelope (RFC 1950 §2.2).
struct Adler32 {
    /// The checksum of everything folded so far (1 for the empty input).
    private(set) var checksum: UInt32 = 1

    /// Folds `bytes` into the checksum.
    mutating func update(_ bytes: Span<UInt8>) {
        guard !bytes.isEmpty else {
            return
        }
        checksum = bytes.withUnsafeBufferPointer { buffer in
            guard let base = buffer.baseAddress else {
                return checksum
            }
            return unsafe AemiKernels.adler32Update(checksum, base: base, count: buffer.count)
        }
    }
}
