internal import Synchronization

//
//  OnceLatch.swift
//  HTTPTestSupport
//
//  Lets exactly one of several racing callbacks act — typically the one that resumes a continuation
//  a Network.framework state handler and a timeout both race to complete.
//

/// A latch the first ``take()`` wins; every later call loses.
public final class OnceLatch: Sendable {
    private let taken = Mutex(false)

    /// Creates an untaken latch.
    public init() {
        // Untaken until the first `take()`.
    }

    /// Takes the latch: `true` for the first caller only.
    public func take() -> Bool {
        taken.withLock { taken in
            defer { taken = true }
            return !taken
        }
    }

    deinit {
        // No teardown beyond ARC.
    }
}
