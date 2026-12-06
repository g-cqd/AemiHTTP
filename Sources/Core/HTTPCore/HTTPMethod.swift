//
//  HTTPMethod.swift
//  HTTPCore
//
//  RFC 9110 §9 — Methods.
//

/// An HTTP request method (RFC 9110 §9).
///
/// The method token is a case-sensitive `token` (RFC 9110 §9.1): `GET` and `get` are distinct.
/// Construction validates the token grammar, so an `HTTPMethod` can never hold a value that would
/// be illegal on the wire. Common methods are available as constants (e.g. ``get``); any other
/// valid token (such as `PROPFIND`) can be created with ``init(rawValue:)``.
public struct HTTPMethod: Sendable, Hashable, RawRepresentable {
    /// The method token, guaranteed to satisfy the RFC 9110 §5.6.2 `token` grammar.
    public let rawValue: String

    /// Creates a method from a token, returning `nil` if `rawValue` is not a valid `token`.
    public init?(rawValue: String) {
        guard FieldValidation.isToken(rawValue.utf8) else {
            return nil
        }
        self.rawValue = rawValue
    }

    /// Parses a method directly from wire bytes without allocating a `String` for the standard
    /// RFC 9110 / RFC 5789 methods (`GET`, `POST`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`,
    /// `PATCH`, `CONNECT`, `TRACE`).
    public init?(validating bytes: RawSpan) {
        if let known = bytes.withUnsafeBytes({ unsafe Self.matchStandard($0) }) {
            self = known
            return
        }
        let raw = bytes.withUnsafeBytes { unsafe String(decoding: $0, as: Unicode.UTF8.self) }
        self.init(rawValue: raw)
    }

    private static let standardMethods: [(StaticString, Self)] = [
        ("GET", .get),
        ("POST", .post),
        ("HEAD", .head),
        ("PUT", .put),
        ("DELETE", .delete),
        ("OPTIONS", .options),
        ("PATCH", .patch),
        ("CONNECT", .connect),
        ("TRACE", .trace),
        ("QUERY", .query)
    ]

    private static func matchStandard(_ bytes: UnsafeRawBufferPointer) -> Self? {
        let len = bytes.count
        guard len >= 3, len <= 7 else {
            return nil
        }
        var index = 0
        let total = standardMethods.count
        while index < total {
            let entry = standardMethods[index]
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

    /// Creates a method from a token already known to be valid (used for the registered constants).
    @usableFromInline
    init(unchecked rawValue: String) {
        self.rawValue = rawValue
    }

    /// `GET` (RFC 9110 §9.3.1).
    public static let get = Self(unchecked: "GET")
    /// `HEAD` (RFC 9110 §9.3.2).
    public static let head = Self(unchecked: "HEAD")
    /// `POST` (RFC 9110 §9.3.3).
    public static let post = Self(unchecked: "POST")
    /// `PUT` (RFC 9110 §9.3.4).
    public static let put = Self(unchecked: "PUT")
    /// `DELETE` (RFC 9110 §9.3.5).
    public static let delete = Self(unchecked: "DELETE")
    /// `CONNECT` (RFC 9110 §9.3.6).
    public static let connect = Self(unchecked: "CONNECT")
    /// `OPTIONS` (RFC 9110 §9.3.7).
    public static let options = Self(unchecked: "OPTIONS")
    /// `TRACE` (RFC 9110 §9.3.8).
    public static let trace = Self(unchecked: "TRACE")
    /// `PATCH` (RFC 5789).
    public static let patch = Self(unchecked: "PATCH")
    /// `QUERY` (`draft-ietf-httpbis-safe-method-w-body`) — safe, idempotent method with a request body.
    public static let query = Self(unchecked: "QUERY")

    /// Whether the method is "safe" — essentially read-only semantics (RFC 9110 §9.2.1).
    ///
    /// The registered safe methods are `GET`, `HEAD`, `OPTIONS`, `TRACE`, and `QUERY`. Unknown/custom
    /// methods are treated as unsafe (the conservative default).
    public var isSafe: Bool {
        switch self {
            case .get, .head, .options, .trace, .query:
                true
            default:
                false
        }
    }

    /// Whether the method is idempotent (RFC 9110 §9.2.2).
    ///
    /// Every safe method is idempotent; additionally `PUT` and `DELETE` are idempotent. Unknown/
    /// custom methods are treated as non-idempotent (the conservative default).
    public var isIdempotent: Bool {
        switch self {
            case .put, .delete:
                true
            default:
                isSafe
        }
    }
}
