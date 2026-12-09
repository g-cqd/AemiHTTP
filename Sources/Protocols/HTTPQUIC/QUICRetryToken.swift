public import Crypto

//
//  QUICRetryToken.swift
//  HTTPQUIC
//
//  RFC 9000 §8.1.2: a server proves a client owns its address by sending a Retry with a token the
//  client must echo in its next Initial. The token is stateless: AES-256-GCM under a key that never
//  leaves the listener, authenticating the client's address as associated data, and carrying what
//  the server must remember about the first Initial — its Destination Connection ID and the Source
//  Connection ID the Retry chose (§7.3) — with the time it was issued, so it expires (§8.1.3).
//

/// Seals and opens the address-validation tokens a server's Retry packets carry.
public struct QUICRetryTokenSealer: Sendable {
    /// What a valid token records about the exchange it was issued for.
    public struct Contents: Sendable, Equatable {
        /// The Destination Connection ID of the client's first Initial.
        public let originalDestinationConnectionID: [UInt8]
        /// The Source Connection ID of the Retry, which the client's next Initial is addressed to.
        public let retrySourceConnectionID: [UInt8]

        /// Records an exchange whose first Initial went to `original` and whose Retry came from `retry`.
        public init(
            originalDestinationConnectionID original: [UInt8],
            retrySourceConnectionID retry: [UInt8]
        ) {
            originalDestinationConnectionID = original
            retrySourceConnectionID = retry
        }
    }

    /// What opening a token found.
    public enum Verdict: Sendable, Equatable {
        /// Issued here, for this address, within its lifetime.
        case valid(Contents)
        /// Issued here for this address, but too long ago.
        case expired
        /// Not issued here, or not for this address: as good as no token (RFC 9000 §8.1.3).
        case unrecognized
    }

    /// How long a client has to answer a Retry: a round trip, with ample room.
    public static let defaultLifetime: Duration = .seconds(10)

    /// Distinguishes this layout from any other the key might seal in the future.
    private static let format: UInt8 = 1

    private let key: SymmetricKey
    private let epoch: ContinuousClock.Instant
    /// How long an issued token stays valid.
    public let lifetime: Duration

    /// Creates a sealer with a fresh random key; tokens it issues expire after `lifetime`.
    public init(lifetime: Duration = defaultLifetime, now: ContinuousClock.Instant = .now) {
        key = SymmetricKey(size: .bits256)
        epoch = now
        self.lifetime = lifetime
    }

    /// Seals `contents` into a token valid only from `address` (the peer's socket address bytes).
    public func seal(
        _ contents: Contents,
        for address: [UInt8],
        at now: ContinuousClock.Instant = .now
    ) -> [UInt8]? {
        let issued = milliseconds(since: epoch, at: now)
        var plaintext: [UInt8] = [Self.format]
        for shift in stride(from: 56, through: 0, by: -8) {
            plaintext.append(UInt8((issued >> shift) & 0xFF))
        }
        plaintext.append(UInt8(contents.originalDestinationConnectionID.count))
        plaintext += contents.originalDestinationConnectionID
        plaintext.append(UInt8(contents.retrySourceConnectionID.count))
        plaintext += contents.retrySourceConnectionID
        guard let box = try? AES.GCM.seal(plaintext, using: key, authenticating: address),
            let combined = box.combined
        else {
            return nil
        }
        return Array(combined)
    }

    /// Opens `token` received from `address`.
    public func open(
        _ token: [UInt8],
        from address: [UInt8],
        at now: ContinuousClock.Instant = .now
    ) -> Verdict {
        guard let box = try? AES.GCM.SealedBox(combined: token),
            let opened = try? AES.GCM.open(box, using: key, authenticating: address)
        else {
            return .unrecognized
        }
        let plaintext = Array(opened)
        guard plaintext.count >= 11, plaintext[0] == Self.format else {
            return .unrecognized
        }
        let issued = plaintext[1 ..< 9].reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        let current = milliseconds(since: epoch, at: now)
        guard issued <= current, .milliseconds(Int64(clamping: current - issued)) <= lifetime else {
            return .expired
        }
        var cursor = 9
        func identifier() -> [UInt8]? {
            guard cursor < plaintext.count else {
                return nil
            }
            let length = Int(plaintext[cursor])
            let end = cursor + 1 + length
            guard length <= 20, end <= plaintext.count else {
                return nil
            }
            defer { cursor = end }
            return Array(plaintext[cursor + 1 ..< end])
        }
        guard let original = identifier(), let retry = identifier(), cursor == plaintext.count
        else {
            return .unrecognized
        }
        return .valid(
            Contents(originalDestinationConnectionID: original, retrySourceConnectionID: retry)
        )
    }

    /// Whole milliseconds from `start` to `now`, zero if `now` is earlier.
    private func milliseconds(
        since start: ContinuousClock.Instant, at now: ContinuousClock.Instant
    ) -> UInt64 {
        let elapsed = max(.zero, now - start).components
        return UInt64(elapsed.seconds) * 1_000 + UInt64(elapsed.attoseconds / 1_000_000_000_000_000)
    }
}
