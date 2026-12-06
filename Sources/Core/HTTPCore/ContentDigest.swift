//
//  ContentDigest.swift
//  HTTPCore
//
//  RFC 9530 Digest Fields (`Content-Digest`, `Repr-Digest`, `Want-Content-Digest`,
//  `Want-Repr-Digest`). Encoded as RFC 9651 Structured Field Dictionaries mapping registered hash
//  algorithm keys (`sha-256`, `sha-512`) to Byte Sequence digest values (`sha-256=:...:`).
//  Pure value codec in HTTPCore (no Crypto dependency); cryptographic hashing and middleware live
//  in HTTPServer / HTTPAuth.
//

/// RFC 9530 Digest Fields codec (`Content-Digest`, `Repr-Digest`, `Want-Content-Digest`,
/// `Want-Repr-Digest`).
public enum ContentDigest {
    /// Active hash algorithms from the IANA HTTP Digest Algorithm Values registry (RFC 9530 §5).
    public enum Algorithm: String, Sendable, Equatable, Hashable, CaseIterable {
        /// SHA-256 (`sha-256`, 32-byte digest).
        case sha256 = "sha-256"
        /// SHA-512 (`sha-512`, 64-byte digest).
        case sha512 = "sha-512"

        /// Expected raw digest byte length for this algorithm.
        public var byteCount: Int {
            switch self {
                case .sha256:
                    32
                case .sha512:
                    64
            }
        }
    }

    /// One `(algorithm, digestBytes)` entry in a `Content-Digest` or `Repr-Digest` dictionary.
    public struct Entry: Sendable, Equatable {
        /// Lowercase algorithm identifier (for example, `"sha-256"`).
        public let algorithm: String
        /// Raw decoded digest octets.
        public let bytes: [UInt8]

        /// Creates a digest entry for `algorithm` and raw `bytes`.
        public init(algorithm: String, bytes: [UInt8]) {
            self.algorithm = algorithm
            self.bytes = bytes
        }

        /// Creates a digest entry for a registered ``Algorithm``.
        public init(_ algorithm: Algorithm, bytes: [UInt8]) {
            self.algorithm = algorithm.rawValue
            self.bytes = bytes
        }
    }

    /// One `(algorithm, preference)` entry in a `Want-Content-Digest` or `Want-Repr-Digest` field
    /// (RFC 9530 §4 — integer priority `0...10`, where `0` refuses the algorithm).
    public struct Preference: Sendable, Equatable {
        /// Lowercase algorithm identifier.
        public let algorithm: String
        /// Preference weight in `0...10` (`0` means not acceptable).
        public let priority: Int

        /// Creates a digest preference entry.
        public init(algorithm: String, priority: Int) {
            self.algorithm = algorithm
            self.priority = priority
        }
    }

    /// Parses a `Content-Digest` or `Repr-Digest` Structured Field Dictionary (RFC 9530 §2–§3).
    ///
    /// Returns `nil` if the header is not a valid RFC 9651 dictionary or if any entry is not a
    /// Byte Sequence item (fail-closed per RFC 9530 §2).
    public static func parse(_ headerValue: String) -> [Entry]? {
        guard let dict = try? StructuredFields.parseDictionary(headerValue) else {
            return nil
        }
        var entries: [Entry] = []
        entries.reserveCapacity(dict.count)
        for member in dict {
            guard case .item(let item) = member.value,
                case .byteSequence(let bytes) = item.bareItem
            else {
                return nil
            }
            entries.append(Entry(algorithm: member.key, bytes: bytes))
        }
        return entries
    }

    /// Serializes digest entries into a canonical RFC 9530 Structured Field Dictionary value.
    public static func serialize(
        _ entries: [Entry]
    ) throws(StructuredFields.SerializeError) -> String {
        let dict = entries.map { entry in
            StructuredFields.DictionaryEntry(
                key: entry.algorithm,
                value: .item(StructuredFields.Item(.byteSequence(entry.bytes)))
            )
        }
        return try StructuredFields.serialize(dictionary: dict)
    }

    /// Parses a `Want-Content-Digest` or `Want-Repr-Digest` dictionary (RFC 9530 §4).
    ///
    /// Returns `nil` if the header is malformed or any priority falls outside `0...10`.
    public static func parseWant(_ headerValue: String) -> [Preference]? {
        guard let dict = try? StructuredFields.parseDictionary(headerValue) else {
            return nil
        }
        var prefs: [Preference] = []
        prefs.reserveCapacity(dict.count)
        for member in dict {
            guard case .item(let item) = member.value,
                case .integer(let raw) = item.bareItem,
                raw >= 0, raw <= 10
            else {
                return nil
            }
            prefs.append(Preference(algorithm: member.key, priority: Int(raw)))
        }
        return prefs
    }

    /// Picks the highest-priority supported algorithm from a `Want-Content-Digest` /
    /// `Want-Repr-Digest` header, or `nil` when none of `supported` is acceptable (`priority > 0`).
    public static func negotiate(
        wantHeader: String,
        supported: [Algorithm] = [.sha256, .sha512]
    ) -> Algorithm? {
        guard let prefs = parseWant(wantHeader) else {
            return nil
        }
        var best: (algorithm: Algorithm, priority: Int)?
        for pref in prefs where pref.priority > 0 {
            guard let alg = Algorithm(rawValue: pref.algorithm), supported.contains(alg) else {
                continue
            }
            if let current = best {
                if pref.priority > current.priority { best = (alg, pref.priority) }
            }
            else {
                best = (alg, pref.priority)
            }
        }
        return best?.algorithm
    }

    /// Constant-time byte comparison for digest verification (prevents timing side-channels).
    public static func constantTimeEqual(_ lhs: [UInt8], _ rhs: [UInt8]) -> Bool {
        guard lhs.count == rhs.count else {
            return false
        }
        var diff: UInt8 = 0
        for i in lhs.indices {
            diff |= lhs[i] ^ rhs[i]
        }
        return diff == 0
    }
}
