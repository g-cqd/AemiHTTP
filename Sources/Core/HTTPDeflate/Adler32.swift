//
//  Adler32.swift
//  HTTPDeflate
//
//  RFC 1950 §2.2 / §9 — the Adler-32 checksum the zlib envelope carries: `s2·65536 + s1` over
//  prime 65521, seeded at 1. Delegates to `AemiKernels.adler32Update` (arm64 NEON ~21.4 GB/s,
//  x86-64 AVX2 / SSSE3, and exact scalar fallback), ~6× faster than a scalar loop.
//

internal import AemiKernels

/// The running Adler-32 checksum of the zlib envelope (RFC 1950 §2.2).
struct Adler32 {
    /// The checksum of everything folded so far (1 for the empty input).
    private(set) var checksum: UInt32 = 1

    /// Folds `bytes` into the checksum via `AemiKernels.adler32Update`.
    mutating func update(_ bytes: Span<UInt8>) {
        guard !bytes.isEmpty else { return }
        let current = checksum
        checksum = bytes.withUnsafeBufferPointer { buf in
            guard let base = buf.baseAddress else { return current }
            return unsafe AemiKernels.adler32Update(current, base: base, count: buf.count)
        }
    }
}
