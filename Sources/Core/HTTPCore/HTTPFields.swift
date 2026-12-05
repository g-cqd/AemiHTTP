//
//  HTTPFields.swift
//  HTTPCore
//
//  RFC 9110 §5 — an ordered collection of header (or trailer) fields.
//

/// An ordered collection of HTTP fields (RFC 9110 §5).
///
/// Backed by a single contiguous array rather than a hash map: header sections are small (typically
/// well under 32 fields), so an ordered array with linear lookup is more cache-friendly and
/// allocates less than a dictionary, while preserving the on-the-wire order that RFC 9110 §5.3
/// makes significant for repeated field names.
public struct HTTPFields: Sendable, Equatable {
    @usableFromInline
    var storage: [HTTPField]

    /// 64-bit presence Bloom mask keyed by each present field's `canonicalName` tag.
    ///
    /// A zero bit proves the field is absent in a single bitwise AND — eliminating ~20 linear
    /// header scans per request across SecurityHeaders, Compression, CORS, Range, Cache, and
    /// ConditionalRequest middlewares. Equal `storage` always yields equal `presenceMask`, so
    /// synthesized `Equatable` stays exact.
    @usableFromInline
    var presenceMask: UInt64 = 0

    /// Creates an empty field collection.
    public init() {
        storage = []
    }

    /// Creates a field collection from an ordered list of fields.
    public init(_ fields: [HTTPField]) {
        storage = fields
        var mask: UInt64 = 0
        for field in fields {
            mask |= Self.maskBit(for: field.name)
        }
        presenceMask = mask
    }

    @inlinable
    static func maskBit(for name: HTTPFieldName) -> UInt64 {
        name.presenceBit
    }

    private mutating func rebuildMask() {
        var mask: UInt64 = 0
        for field in storage {
            mask |= Self.maskBit(for: field.name)
        }
        presenceMask = mask
    }

    /// Reserves storage for at least `minimumCapacity` field lines.
    ///
    /// A parser that appends a known-ish number of headers reserves once up front to avoid the geometric
    /// buffer re-grows (each copying every `HTTPField` struct) — cutting per-request allocator traffic
    /// and the growth-spike tail.
    @inlinable
    public mutating func reserveCapacity(_ minimumCapacity: Int) {
        storage.reserveCapacity(minimumCapacity)
    }

    /// The combined value of every field line named `name`, or `nil` if none are present.
    ///
    /// Per RFC 9110 §5.3, repeated field lines sharing a name are combined into one value by
    /// joining them in order, separated by `", "`. **Exception:** `Set-Cookie` must not be combined
    /// this way (RFC 9110 §5.3, RFC 6265 §5.2) — read it with ``values(for:)`` instead.
    public subscript(name: HTTPFieldName) -> String? {
        guard presenceMask & Self.maskBit(for: name) != 0 else {
            return nil
        }
        var combined: String?
        for field in storage where field.name == name {
            if combined == nil {
                combined = field.value  // single match (the common case): returned as-is, no copy
            }
            else {
                // Grow one buffer in place instead of building O(n²) intermediate concatenations.
                combined?.append(", ")
                combined?.append(field.value)
            }
        }
        return combined
    }

    /// Every value for `name`, in order, as separate strings (never combined).
    public func values(for name: HTTPFieldName) -> [String] {
        guard presenceMask & Self.maskBit(for: name) != 0 else {
            return []
        }
        return storage.compactMap { $0.name == name ? $0.value : nil }
    }

    /// The number of field lines named `name`.
    ///
    /// Counts in place — unlike `values(for:).count` it allocates no intermediate array, which
    /// matters on the hot path (e.g. enforcing exactly one `Host`).
    public func count(for name: HTTPFieldName) -> Int {
        guard presenceMask & Self.maskBit(for: name) != 0 else {
            return 0
        }
        var count = 0
        for field in storage where field.name == name { count += 1 }
        return count
    }

    /// Whether any field line named `name` is present.
    @inlinable
    public func contains(_ name: HTTPFieldName) -> Bool {
        guard presenceMask & Self.maskBit(for: name) != 0 else {
            return false
        }
        return storage.contains { $0.name == name }
    }

    /// Appends a field line, preserving order and any existing lines of the same name.
    @inlinable
    public mutating func append(_ field: HTTPField) {
        storage.append(field)
        presenceMask |= Self.maskBit(for: field.name)
    }

    /// Appends a field line built from `value` and `name`.
    ///
    /// Returns `false` (leaving the collection unchanged) if `value` is not a legal `field-value`.
    @discardableResult
    public mutating func append(_ value: String, for name: HTTPFieldName) -> Bool {
        guard let field = HTTPField(name: name, value: value) else {
            return false
        }
        storage.append(field)
        presenceMask |= Self.maskBit(for: name)
        return true
    }

    /// Replaces every field line named `name` with a single line carrying `value`.
    ///
    /// Returns `false` (leaving the collection unchanged) if `value` is not a legal `field-value`.
    /// A surviving replacement is placed at the position of the first removed line, else appended.
    @discardableResult
    public mutating func setValue(_ value: String, for name: HTTPFieldName) -> Bool {
        guard let field = HTTPField(name: name, value: value) else {
            return false
        }
        let bit = Self.maskBit(for: name)
        if presenceMask & bit != 0, let firstIndex = storage.firstIndex(where: { $0.name == name })
        {
            storage.removeAll { $0.name == name }
            storage.insert(field, at: firstIndex)
        }
        else {
            storage.append(field)
            presenceMask |= bit
        }
        return true
    }

    /// Removes every field line named `name`.
    public mutating func removeAll(named name: HTTPFieldName) {
        guard presenceMask & Self.maskBit(for: name) != 0 else {
            return
        }
        storage.removeAll { $0.name == name }
        rebuildMask()
    }

    /// An empty field collection — a readable alias for `HTTPFields()`.
    public static var empty: Self { Self() }
}
