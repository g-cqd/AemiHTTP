//
//  HTTPFieldName.swift
//  HTTPCore
//
//  RFC 9110 §5.1 — Field Names (and the lower-case requirement of RFC 9113 §8.2 / RFC 9114 §4.2).
//

/// The name of an HTTP field (RFC 9110 §5.1).
///
/// A field name is a `token` (RFC 9110 §5.6.2) compared **case-insensitively** over ASCII. Every
/// name carries a ``canonicalName`` (ASCII-lower-cased) — the form used for comparison and required
/// on the HTTP/2 and HTTP/3 wire — and preserves its original spelling via ``rawName``.
///
/// The original spelling is stored **without heap allocation** when it is known at compile time: the
/// registered constants pass a `StaticString`. Names parsed from the wire at runtime are stored as
/// `String`. Equality and hashing use the canonical form, so `"Content-Type"` and `"content-type"`
/// are equal and collide in a `Set`/`Dictionary`.
public struct HTTPFieldName: Sendable, Hashable {
    /// Backing storage for the original field-name spelling.
    enum RawName: Sendable {
        /// A compile-time name (a registered constant) — stored without heap allocation.
        case literal(StaticString)
        /// A name parsed at runtime.
        case parsed(String)
    }

    let storage: RawName

    /// The ASCII-lower-cased name (e.g. `"content-type"`) — the HTTP/2 / HTTP/3 wire form and the
    /// key used for case-insensitive comparison.
    public let canonicalName: String

    /// Precomputed single-bit presence Bloom tag for O(1) `HTTPFields.contains(_:)` / lookup.
    @usableFromInline
    let presenceBit: UInt64

    /// The field name in its original spelling (e.g. `"Content-Type"`).
    ///
    /// Materializes a `String` for the registered-constant (`StaticString`) case; prefer
    /// ``appendRawNameUTF8(to:)`` on the response hot path, which avoids that allocation.
    public var rawName: String {
        switch storage {
            case .literal(let name):
                name.description
            case .parsed(let name):
                name
        }
    }

    /// Appends the original-spelling name as UTF-8 bytes to `output`.
    ///
    /// Zero-allocation for the registered-constant case — `StaticString.withUTF8Buffer` exposes the
    /// literal's bytes directly, so the response serializer no longer builds a throwaway `String` per
    /// header (it ran once for every registered name — Content-Type, Server, Date, … — on every
    /// response).
    public func appendRawNameUTF8(to output: inout [UInt8]) {
        switch storage {
            case .literal(let name):
                name.withUTF8Buffer { unsafe output.append(contentsOf: $0) }
            case .parsed(let name):
                output.append(contentsOf: name.utf8)
        }
    }

    /// Creates a field name from a runtime token, returning `nil` if it is not a valid `token`.
    public init?(_ name: String) {
        guard FieldValidation.isToken(name.utf8) else {
            return nil
        }
        self.storage = .parsed(name)
        // h2/h3 field names arrive lower-case, so reuse the input when possible to avoid allocating.
        let canonical: String
        if name.utf8.contains(where: { (0x41 ... 0x5A).contains($0) }) {
            canonical = Self.asciiLowercased(name.utf8)
        }
        else {
            canonical = name
        }
        self.canonicalName = canonical
        self.presenceBit = Self.computePresenceBit(canonical.utf8)
    }

    /// Creates a field name by validating raw bytes (e.g. a parser's borrowed buffer), returning
    /// `nil` if they are not a valid `token`.
    ///
    /// This **concrete, non-generic** overload is the parse hot path: the HTTP/1 header parser already
    /// holds an `UnsafeRawBufferPointer` (from `RawSpan.withUnsafeBytes`), so binding it here avoids the
    /// runtime generic-metadata instantiation a `some Collection` entry point pays *per header field,
    /// per request* across the HTTP1→HTTPCore module boundary (audit: tail-latency variance — the
    /// `_swift_getGenericMetadata` cost the profiler flagged in `parseFieldLine`). The nested
    /// `isToken` / `String(decoding:)` / `asciiLowercased` then see a concrete type and specialize too.
    ///
    /// Validates **before** allocating, so a hostile or malformed name costs no heap. The original
    /// spelling is materialized once; the canonical form reuses it when the bytes are already
    /// lower-case (the h2/h3 hot path), else folds in a single allocation.
    public init?(validating bytes: UnsafeRawBufferPointer) {
        if let interned = unsafe Self.matchCommonHeaderName(bytes) {
            self = interned
            return
        }
        guard unsafe FieldValidation.isToken(bytes) else {
            return nil
        }
        let raw = unsafe String(decoding: bytes, as: Unicode.UTF8.self)
        self.storage = .parsed(raw)
        let canonical: String
        if unsafe bytes.contains(where: { (0x41 ... 0x5A).contains($0) }) {
            canonical = unsafe Self.asciiLowercased(bytes)
        }
        else {
            canonical = raw
        }
        self.canonicalName = canonical
        self.presenceBit = Self.computePresenceBit(canonical.utf8)
    }

    /// Creates a field name from any byte collection, returning `nil` if it is not a valid `token`.
    ///
    /// A convenience over the concrete ``init?(validating:)-(UnsafeRawBufferPointer)`` for non-buffer
    /// callers (HPACK/QPACK, `[UInt8]`): contiguous storage (`Array`, `ArraySlice`, buffers) is routed
    /// to the concrete path with **no copy**; only a genuinely non-contiguous collection pays a one-time
    /// gather. The cross-module hot path stays on the concrete entry, so no per-field generic metadata
    /// is instantiated.
    public init?(validating bytes: some Collection<UInt8>) {
        // Fast path: contiguous storage (`Array`, `ArraySlice`, buffers) routes to the concrete,
        // fully-specialized initializer with no copy.
        if let validated = bytes.withContiguousStorageIfAvailable({
            unsafe Self(validating: UnsafeRawBufferPointer($0))
        }) {
            guard let validated else {
                return nil
            }
            self = validated
            return
        }
        // Rare non-contiguous fallback: validate and materialize **straight off the collection** — no
        // `Array` copy. `isToken` / `String(decoding:)` / `asciiLowercased` each consume the bytes in
        // place, so a non-contiguous `Collection` costs no extra allocation either.
        guard FieldValidation.isToken(bytes) else {
            return nil
        }
        let raw = String(decoding: bytes, as: Unicode.UTF8.self)
        self.storage = .parsed(raw)
        let canonical: String
        if bytes.contains(where: { (0x41 ... 0x5A).contains($0) }) {
            canonical = Self.asciiLowercased(bytes)
        }
        else {
            canonical = raw
        }
        self.canonicalName = canonical
        self.presenceBit = Self.computePresenceBit(canonical.utf8)
    }

    /// Zero-allocation static-literal fast path for the most frequent HTTP/1.1 wire header names.
    ///
    /// Only matches exact spellings so `rawName` stays byte-for-byte faithful to the wire; any
    /// unusual casing falls through to the general validator.
    private static let commonHeaderNames: [(StaticString, Self)] = [
        ("Host", titleHost),
        ("host", .host),
        ("Accept-Encoding", titleAcceptEncoding),
        ("accept-encoding", .acceptEncoding),
        ("Connection", titleConnection),
        ("User-Agent", titleUserAgent),
        ("Content-Length", titleContentLength),
        ("content-length", .contentLength),
        ("Content-Type", titleContentType),
        ("content-type", .contentType),
        ("Accept", titleAccept),
        ("Cookie", titleCookie),
        ("Origin", titleOrigin),
        ("Authorization", titleAuthorization),
        ("Cache-Control", titleCacheControl),
        ("If-None-Match", titleIfNoneMatch),
        ("Accept-Language", titleAcceptLanguage),
        ("Transfer-Encoding", titleTransferEncoding),
        ("Referer", titleReferer),
        ("Keep-Alive", titleKeepAlive),
        ("Date", titleDate)
    ]

    /// Indexed `while` loop (not `for-in`) so debug allocation oracles pay zero iterator
    /// allocations per field line (and fast-rejects on length before comparing bytes).
    private static func matchCommonHeaderName(_ bytes: UnsafeRawBufferPointer) -> Self? {
        let len = bytes.count
        guard len >= 4, len <= 17 else {
            return nil
        }
        var index = 0
        let total = commonHeaderNames.count
        while index < total {
            let entry = commonHeaderNames[index]
            if entry.0.utf8CodeUnitCount == len, unsafe equalsLiteral(bytes, entry.0) {
                return entry.1
            }
            index &+= 1
        }
        return nil
    }

    private static func equalsLiteral(
        _ bytes: UnsafeRawBufferPointer, _ literal: StaticString
    ) -> Bool {
        guard bytes.count == literal.utf8CodeUnitCount, let base = bytes.baseAddress else {
            return false
        }
        let target = unsafe literal.utf8Start
        var i = 0
        let count = bytes.count
        while i < count {
            if unsafe base.load(fromByteOffset: i, as: UInt8.self) != (unsafe target[i]) {
                return false
            }
            i &+= 1
        }
        return true
    }

    private static let titleHost = Self(unchecked: "Host")
    private static let titleDate = Self(unchecked: "Date")
    private static let titleAccept = Self(unchecked: "Accept")
    private static let titleCookie = Self(unchecked: "Cookie")
    private static let titleOrigin = Self(unchecked: "Origin")
    private static let titleReferer = Self(unchecked: "Referer")
    private static let titleConnection = Self(unchecked: "Connection")
    private static let titleUserAgent = Self(unchecked: "User-Agent")
    private static let titleKeepAlive = Self(unchecked: "Keep-Alive")
    private static let titleContentType = Self(unchecked: "Content-Type")
    private static let titleAuthorization = Self(unchecked: "Authorization")
    private static let titleCacheControl = Self(unchecked: "Cache-Control")
    private static let titleIfNoneMatch = Self(unchecked: "If-None-Match")
    private static let titleContentLength = Self(unchecked: "Content-Length")
    private static let titleAcceptEncoding = Self(unchecked: "Accept-Encoding")
    private static let titleAcceptLanguage = Self(unchecked: "Accept-Language")
    private static let titleTransferEncoding = Self(unchecked: "Transfer-Encoding")

    /// Creates a name from a compile-time token already known to be valid (the registered
    /// constants), storing the original spelling as a `StaticString` with no heap allocation.
    init(unchecked name: StaticString) {
        self.storage = .literal(name)
        let canonical = name.withUTF8Buffer { unsafe Self.asciiLowercased($0) }
        self.canonicalName = canonical
        self.presenceBit = Self.computePresenceBit(canonical.utf8)
    }

    @usableFromInline
    static func computePresenceBit(_ utf8: String.UTF8View) -> UInt64 {
        var hash: UInt64 = 0xcbf2_9ce4_8422_2325
        for byte in utf8 {
            hash ^= UInt64(byte)
            hash &*= 0x0000_0100_0000_01b3
        }
        return UInt64(1) &<< (hash & 63)
    }

    /// ASCII-lower-cases a validated token's bytes (A–Z → a–z) into a `String`.
    ///
    /// Names are validated ASCII tokens, so an ASCII-only fold is exact and avoids Unicode/locale
    /// case-folding (RFC 9110 §5.1 compares field names case-insensitively). The fold is written
    /// straight into the `String`'s storage in a **single allocation**, instead of building an
    /// intermediate `[UInt8]` (via `map`) and copying it again through `String(decoding:)`.
    static func asciiLowercased(_ utf8: some Collection<UInt8>) -> String {
        String(unsafeUninitializedCapacity: utf8.count) { destination in
            var index = 0
            for byte in utf8 {
                unsafe destination[index] = byte >= 0x41 && byte <= 0x5A ? byte &+ 0x20 : byte
                index &+= 1
            }
            return index
        }
    }

    /// Two field names are equal iff their canonical (ASCII-lower-cased) forms match.
    public static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.canonicalName == rhs.canonicalName
    }

    /// Hashes the canonical (ASCII-lower-cased) form so equal names share a hash bucket.
    public func hash(into hasher: inout Hasher) {
        hasher.combine(canonicalName)
    }
}
