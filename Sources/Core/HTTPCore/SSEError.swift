//
//  SSEError.swift
//  HTTPCore
//
//  Errors raised while decoding a Server-Sent Events stream (WHATWG HTML Standard §9.2).
//

/// Errors raised while decoding an SSE stream.
public enum SSEError: Error, Sendable, Equatable {
    /// A single line or accumulated event exceeded `SSEDecoder.Limits.maximumEventBytes`.
    case eventTooLarge(limit: Int)
}
