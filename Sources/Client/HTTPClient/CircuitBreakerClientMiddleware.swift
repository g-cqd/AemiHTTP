//
//  CircuitBreakerClientMiddleware.swift
//  HTTPClient
//
//  Per-origin circuit breaker (`HTTPClientMiddleware`): opens after `failureThreshold` consecutive
//  transport or 5xx failures and fails fast with `HTTPClientError.connectFailed` until
//  `openDuration` elapses, then allows a half-open probe to close the circuit again.
//

public import HTTPCore
internal import Synchronization

/// Protects callers from cascading failures against degraded upstreams with a per-origin circuit breaker.
public struct CircuitBreakerClientMiddleware: HTTPClientMiddleware {
    private struct OriginState: Sendable {
        var failures: Int = 0
        var openUntil: ContinuousClock.Instant?
    }

    private final class TableBox: Sendable {
        let mutex = Mutex<[String: OriginState]>([:])

        deinit {
            // No teardown beyond ARC.
        }
    }

    private let failureThreshold: Int
    private let openDuration: Duration
    private let table = TableBox()

    /// Creates a circuit breaker opening after `failureThreshold` consecutive failures for `openDuration`.
    public init(failureThreshold: Int = 5, openDuration: Duration = .seconds(30)) {
        self.failureThreshold = max(1, failureThreshold)
        self.openDuration = openDuration
    }

    /// Rejects requests immediately while the origin's circuit is open; otherwise delegates and updates state.
    public func intercept(
        _ request: HTTPRequest,
        body: [UInt8],
        next: @Sendable (HTTPRequest, [UInt8]) async throws(HTTPClientError) -> HTTPClientResponse
    ) async throws(HTTPClientError) -> HTTPClientResponse {
        let key = "\(request.scheme ?? "http")://\(request.effectiveAuthority ?? "")"
        let now = ContinuousClock.now
        let blocked = table.mutex.withLock { state -> Bool in
            if let until = state[key]?.openUntil, now < until {
                return true
            }
            return false
        }
        if blocked {
            throw .connectFailed("circuit breaker open for \(key)")
        }
        do {
            let response = try await next(request, body)
            record(key: key, failed: response.status.code >= 500)
            return response
        }
        catch {
            record(key: key, failed: true)
            throw error
        }
    }

    private func record(key: String, failed: Bool) {
        let now = ContinuousClock.now
        table.mutex.withLock { state in
            var entry = state[key] ?? OriginState()
            if failed {
                entry.failures += 1
                if entry.failures >= failureThreshold {
                    entry.openUntil = now.advanced(by: openDuration)
                    entry.failures = 0
                }
            }
            else {
                entry.failures = 0
                entry.openUntil = nil
            }
            state[key] = entry
        }
    }
}
