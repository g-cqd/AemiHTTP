//
//  ConnectionRace.swift
//  HTTPTransport
//
//  RFC 8305 §5 connection attempt scheduling, kept apart from sockets so it runs on any clock:
//  attempt `i + 1` starts when attempt `i` fails or `delay` after attempt `i` started, whichever
//  comes first. The first success wins and every other attempt is cancelled; a success that lands
//  after the winner is handed to `discard`, so nothing it opened leaks.
//

/// Staggered, fail-fast racing of connection attempts (RFC 8305 §5).
enum ConnectionRace {
    private enum Event<Success: Sendable>: Sendable {
        case finished(Result<Success, any Error>)
        case delayElapsed(rank: Int)
        case delayCancelled
    }

    /// Runs `attempts` attempts, `attempt(rank)` each, and returns the first that succeeds.
    ///
    /// Throws the last attempt's error when every attempt fails, `CancellationError` when the
    /// calling task is cancelled first.
    static func run<Success: Sendable>(
        attempts count: Int,
        delay: Duration,
        clock: some Clock<Duration>,
        attempt: @escaping @Sendable (Int) async throws -> Success,
        discard: @escaping @Sendable (Success) -> Void
    ) async throws -> Success {
        guard count > 0 else {
            throw CancellationError()
        }
        let outcome = await withTaskGroup(of: Event<Success>.self) {
            group -> Result<Success, any Error> in
            var started = 0
            var running = 0
            var winner: Success?
            var lastError: any Error = CancellationError()
            func startNext() {
                start(rank: started, of: count, delay: delay, clock: clock, attempt, in: &group)
                started += 1
                running += 1
            }
            startNext()
            while let event = await group.next() {
                switch event {
                    case .finished(.success(let value)):
                        running -= 1
                        if winner == nil {
                            winner = value
                            group.cancelAll()
                        }
                        else {
                            discard(value)
                        }
                    case .finished(.failure(let error)):
                        running -= 1
                        lastError = error
                        if winner == nil, started < count, !Task.isCancelled {
                            startNext()
                        }
                    case .delayElapsed(let rank):
                        // Only the newest attempt's delay starts another: an older one's attempt
                        // already handed over when it failed.
                        if winner == nil, rank == started - 1, started < count {
                            startNext()
                        }
                    case .delayCancelled:
                        break
                }
                if winner == nil, running == 0, started == count {
                    group.cancelAll()  // only pending delays remain
                }
            }
            return winner.map { .success($0) } ?? .failure(lastError)
        }
        return try outcome.get()
    }

    /// Adds attempt `rank` to `group`, with the delay after which the next one may start.
    private static func start<Success: Sendable>(
        rank: Int,
        of count: Int,
        delay: Duration,
        clock: some Clock<Duration>,
        _ attempt: @escaping @Sendable (Int) async throws -> Success,
        in group: inout TaskGroup<Event<Success>>
    ) {
        group.addTask {
            do {
                return .finished(.success(try await attempt(rank)))
            }
            catch {
                return .finished(.failure(error))
            }
        }
        guard rank + 1 < count else {
            return
        }
        group.addTask {
            do {
                try await clock.sleep(for: delay)
                return .delayElapsed(rank: rank)
            }
            catch {
                return .delayCancelled
            }
        }
    }
}
