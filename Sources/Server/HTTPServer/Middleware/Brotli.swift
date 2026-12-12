//
//  Brotli.swift
//  HTTPServer
//
//  RFC 7932 — Brotli content coding delegating to ``HTTPCore/BrotliCodec`` so server middleware and
//  offline static precompressors share one canonical one-shot encoder.
//

internal import HTTPCore

/// Produces a `br` content-coding body (RFC 7932) via ``HTTPCore/BrotliCodec``.
enum Brotli {
    /// Compresses `input` into a raw Brotli stream, or `nil` if empty or encoding fails.
    static func compress(_ input: [UInt8]) -> [UInt8]? {
        BrotliCodec.compress(input, quality: 4)
    }
}
