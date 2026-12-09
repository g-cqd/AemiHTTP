//
//  HTTPClientOpenResponse.swift
//  HTTPClient
//
//  Non-scoped streaming response returned by ``HTTPClient/openResponse(_:body:)``.
//  Unlike ``HTTPClientStreamingResponse`` (whose connection lease ends when the closure passed to
//  ``HTTPClient/withResponse(_:body:_:)`` returns), ``HTTPClientOpenResponse`` may be stored,
//  returned across function boundaries, or iterated with `for try await chunk in response.body`.
//  The underlying connection lease or multiplexed stream is released exactly once — on normal
//  drain to EOF (returning a clean HTTP/1.1 connection to the pool), on error, on explicit
//  ``cancel()``, or in `deinit` if the response is dropped unread.
//

public import HTTPCore
internal import Synchronization

/// A non-scoped streamed HTTP response returned by ``HTTPClient/openResponse(_:body:)``.
///
/// Read the body incrementally via ``body`` (`for try await chunk in response.body`), ``next()``,
/// or ``collect(maxBytes:)``. If you stop reading early, call ``cancel()`` (or drop the response)
/// to release the underlying connection slot or multiplexed stream immediately.
public final class HTTPClientOpenResponse: Sendable {
    /// The HTTP status code.
    public let status: HTTPStatus
    /// The response header fields.
    public let headerFields: HTTPFields
    /// The HTTP version carrying this response (HTTP/1.0 reports as HTTP/1.1).
    public let httpVersion: HTTPClientProtocol
    /// The TLS version of the connection carrying it; `nil` over cleartext.
    public let tlsVersion: HTTPClientTLSVersion?

    private let nextChunk: @Sendable () async throws -> [UInt8]?
    private let idleTimeout: Duration?
    /// Invoked at most once: `true` if body drained cleanly to EOF, `false` on cancel/error/deinit.
    private let onRelease: @Sendable (Bool) async -> Void
    private let released = Mutex(false)

    /// The response body as an `AsyncSequence` of byte chunks.
    public var body: HTTPClientOpenResponseBody { HTTPClientOpenResponseBody(response: self) }

    init(
        status: HTTPStatus,
        headerFields: HTTPFields,
        httpVersion: HTTPClientProtocol,
        tlsVersion: HTTPClientTLSVersion?,
        idleTimeout: Duration?,
        nextChunk: @escaping @Sendable () async throws -> [UInt8]?,
        onRelease: @escaping @Sendable (Bool) async -> Void
    ) {
        self.status = status
        self.headerFields = headerFields
        self.httpVersion = httpVersion
        self.tlsVersion = tlsVersion
        self.idleTimeout = idleTimeout
        self.nextChunk = nextChunk
        self.onRelease = onRelease
    }

    deinit {
        if claimRelease() {
            let release = onRelease
            Task.detached {
                await release(false)
            }
        }
    }

    /// Reads the next chunk of the response body, or `nil` when the body is complete.
    ///
    /// Draining to `nil` releases the underlying connection back to the pool (for HTTP/1.1) before
    /// returning. Any error or task cancellation releases the lease immediately as unclean.
    public func next() async throws -> [UInt8]? {
        guard !released.withLock(\.self) else {
            return nil
        }
        do {
            let chunk = try await withIdleDeadline(idleTimeout, nextChunk)
            if chunk == nil {
                await releaseOnce(drained: true)
            }
            return chunk
        }
        catch {
            await releaseOnce(drained: false)
            throw error
        }
    }

    /// Collects the remaining body into a single byte array (bounded by `maxBytes`).
    public func collect(maxBytes: Int = 64 * 1_024 * 1_024) async throws -> [UInt8] {
        do {
            return try await collectStreamingBody(maxBytes: maxBytes, next: next)
        }
        catch {
            await releaseOnce(drained: false)
            throw error
        }
    }

    /// Cancels reading the remaining body and releases the underlying connection or stream now.
    public func cancel() async {
        await releaseOnce(drained: false)
    }

    private func claimRelease() -> Bool {
        released.withLock { already in
            if already {
                return false
            }
            already = true
            return true
        }
    }

    private func releaseOnce(drained: Bool) async {
        guard claimRelease() else {
            return
        }
        await onRelease(drained)
    }
}
