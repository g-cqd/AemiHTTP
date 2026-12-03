//
//  HTTPETag.swift
//  HTTPCore
//
//  RFC 9110 §8.8.3 — strongly-typed HTTP entity tag (`"opaque"` or `W/"opaque"`) with built-in
//  strong and weak comparison semantics (§8.8.3.2).
//

/// A validated RFC 9110 §8.8.3 HTTP entity tag.
public struct HTTPETag: Sendable, Hashable, CustomStringConvertible {
    /// Whether this entity tag is weak (`W/"..."`).
    public let isWeak: Bool
    /// The unquoted opaque tag value.
    public let tag: String

    /// The wire header representation (`"..."` or `W/"..."`).
    public var description: String {
        isWeak ? "W/\"\(tag)\"" : "\"\(tag)\""
    }

    /// Creates a strong entity tag (`"tag"`).
    public static func strong(_ tag: String) -> Self? {
        Self(tag: tag, isWeak: false)
    }

    /// Creates a weak entity tag (`W/"tag"`).
    public static func weak(_ tag: String) -> Self? {
        Self(tag: tag, isWeak: true)
    }

    /// Creates a validated entity tag (rejects quotes and non-etagc bytes per RFC 9110 §8.8.3).
    public init?(tag: String, isWeak: Bool = false) {
        for byte in tag.utf8 {
            // etagc = %x21 / %x23-7E / obs-text (%x80-FF)
            guard byte == 0x21 || (byte >= 0x23 && byte <= 0x7E) || byte >= 0x80 else {
                return nil
            }
        }
        self.isWeak = isWeak
        self.tag = tag
    }

    /// Parses a wire `ETag` header value (`"..."` or `W/"..."`).
    public init?(parsing headerValue: String) {
        var slice = headerValue[...]
        let weak: Bool
        if slice.hasPrefix("W/") {
            weak = true
            slice = slice.dropFirst(2)
        }
        else {
            weak = false
        }
        guard slice.count >= 2, slice.first == "\"", slice.last == "\"" else {
            return nil
        }
        self.init(tag: String(slice.dropFirst().dropLast()), isWeak: weak)
    }

    /// RFC 9110 §8.8.3.2 strong comparison: both tags must be strong and have identical opaque bytes.
    public func strongEquals(_ other: Self) -> Bool {
        !isWeak && !other.isWeak && tag == other.tag
    }

    /// RFC 9110 §8.8.3.2 weak comparison: opaque bytes match regardless of weakness.
    public func weakEquals(_ other: Self) -> Bool {
        tag == other.tag
    }
}
