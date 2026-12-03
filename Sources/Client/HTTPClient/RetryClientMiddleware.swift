//
//  RetryClientMiddleware.swift
//  HTTPClient
//
//  RFC 9110 §9.2.2 idempotent-request retry middleware with exponential backoff + jitter and
//  `Retry-After` observance on `429` / `503` responses. Non-idempotent methods (`POST`, `PATCH`)
//  are never retried automatically.
//

public import HTTPCore

/// Retries failed idempotent ``HTTPClient`` requests with exponential backoff and jitter.
public struct RetryClientMiddleware: HTTPClientMiddleware {
    /// Maximum retry attempts after the initial try.
    public let maxRetries: Int
    /// Base delay before the first retry (doubles on each subsequent attempt).
    public let baseDelay: Duration
    /// Maximum delay cap (also caps server-sent `Retry-After` waits).
    public let maxDelay: Duration
    /// HTTP status codes eligible for retry (default: 408, 429, 500, 502, 503, 504).
    public let retryableStatusCodes: Set<UInt16>

    /// Creates retry middleware.
    public init(
        maxRetries: Int = 3,
        baseDelay: Duration = .milliseconds(100),
        maxDelay: Duration = .seconds(10),
        retryableStatusCodes: Set<UInt16> = [408, 429, 500, 502, 503, 504]
    ) {
        self.maxRetries = max(0, maxRetries)
        self.baseDelay = baseDelay
        self.maxDelay = maxDelay
        self.retryableStatusCodes = retryableStatusCodes
    }

    /// Executes `next`, retrying idempotent requests on transient failures or retryable statuses.
    public func intercept(
        _ request: HTTPRequest,
        body: [UInt8],
        next: @Sendable (HTTPRequest, [UInt8]) async throws(HTTPClientError) -> HTTPClientResponse
    ) async throws(HTTPClientError) -> HTTPClientResponse {
        guard Self.isIdempotent(request.method), maxRetries > 0 else {
            return try await next(request, body)
        }
        var attempt = 0
        while true {
            let outcome: Result<HTTPClientResponse, HTTPClientError>
            do {
                outcome = .success(try await next(request, body))
            }
            catch {
                outcome = .failure(error)
            }
            switch outcome {
                case .success(let response):
                    guard attempt < maxRetries, retryableStatusCodes.contains(response.status.code)
                    else {
                        return response
                    }
                    let wait = delay(
                        forAttempt: attempt,
                        retryAfterHeader: response.headerFields[.retryAfter]
                    )
                    attempt += 1
                    try? await Task.sleep(for: wait)
                    if Task.isCancelled {
                        throw .cancelled
                    }
                case .failure(let error):
                    guard attempt < maxRetries, Self.isTransient(error) else {
                        throw error
                    }
                    let wait = delay(forAttempt: attempt, retryAfterHeader: nil)
                    attempt += 1
                    try? await Task.sleep(for: wait)
                    if Task.isCancelled {
                        throw .cancelled
                    }
            }
        }
    }

    private func delay(forAttempt attempt: Int, retryAfterHeader: String?) -> Duration {
        if let raw = retryAfterHeader, let seconds = Int(raw), seconds > 0 {
            return min(Duration.seconds(seconds), maxDelay)
        }
        let factor = 1 << min(attempt, 10)
        let rawDelay = baseDelay * factor
        let capped = min(rawDelay, maxDelay)
        let jitterFactor = Double.random(in: 0.5 ... 1.0)
        return capped * jitterFactor
    }

    private static func isIdempotent(_ method: HTTPMethod) -> Bool {
        switch method {
            case .get, .head, .put, .delete, .options, .trace:
                true
            default:
                false
        }
    }

    private static func isTransient(_ error: HTTPClientError) -> Bool {
        switch error {
            case .connectFailed, .connectionClosed, .timedOut:
                true
            default:
                false
        }
    }
}
