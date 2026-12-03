//
//  HTTPMediaType.swift
//  HTTPCore
//
//  RFC 9110 §8.3.1 — strongly-typed `media-type = type "/" subtype parameters`. Replaces raw
//  `Content-Type` string comparisons with a validated value type preserving case-insensitive
//  type/subtype equality and parameter access (such as `charset`).
//

/// A parsed RFC 9110 §8.3.1 HTTP media type (`type/subtype; param=value`).
public struct HTTPMediaType: Sendable, Hashable, CustomStringConvertible {
    /// Lowercased top-level media type (e.g. `"application"`, `"text"`).
    public let type: String
    /// Lowercased subtype (e.g. `"json"`, `"html"`, `"event-stream"`).
    public let subtype: String
    /// Optional lowercased-key parameter map (e.g. `["charset": "utf-8"]`).
    public let parameters: [String: String]

    /// The `"type/subtype"` essence without parameters.
    public var essence: String { "\(type)/\(subtype)" }

    /// The `charset` parameter value, if present.
    public var charset: String? { parameters["charset"] }

    /// Rendered `Content-Type` header value.
    public var description: String {
        guard !parameters.isEmpty else {
            return essence
        }
        let sorted = parameters.keys.sorted()
            .map { key in
                "\(key)=\(parameters[key] ?? "")"
            }
        return "\(essence); \(sorted.joined(separator: "; "))"
    }

    /// Creates a validated media type directly.
    public init?(type: String, subtype: String, parameters: [String: String] = [:]) {
        guard FieldValidation.isToken(type.utf8), FieldValidation.isToken(subtype.utf8) else {
            return nil
        }
        self.type = type.lowercased()
        self.subtype = subtype.lowercased()
        var normalized: [String: String] = [:]
        for (key, value) in parameters {
            guard FieldValidation.isToken(key.utf8) else {
                return nil
            }
            normalized[key.lowercased()] = value
        }
        self.parameters = normalized
    }

    /// Parses an RFC 9110 `Content-Type` field value (e.g. `"application/json; charset=utf-8"`).
    public init?(parsing headerValue: String) {
        let parts = headerValue.split(separator: ";", omittingEmptySubsequences: false)
        guard let first = parts.first else {
            return nil
        }
        let main = Self.trimOWS(first)
        guard let slash = main.firstIndex(of: "/") else {
            return nil
        }
        let rawType = String(main[..<slash])
        let rawSubtype = String(main[main.index(after: slash)...])
        var params: [String: String] = [:]
        for rawParam in parts.dropFirst() {
            let trimmed = Self.trimOWS(rawParam)
            guard !trimmed.isEmpty, let eq = trimmed.firstIndex(of: "=") else {
                continue
            }
            let key = String(Self.trimOWS(trimmed[..<eq])).lowercased()
            var val = Self.trimOWS(trimmed[trimmed.index(after: eq)...])
            if val.count >= 2, val.first == "\"", val.last == "\"" {
                val = val.dropFirst().dropLast()
            }
            params[key] = String(val)
        }
        self.init(type: rawType, subtype: rawSubtype, parameters: params)
    }

    /// Whether `self` matches `other` on `type/subtype` (ignoring parameters; supports `*` wildcards).
    public func matches(_ pattern: Self) -> Bool {
        let typeOK = pattern.type == "*" || pattern.type == type
        let subOK = pattern.subtype == "*" || pattern.subtype == subtype
        return typeOK && subOK
    }

    private static func trimOWS(_ text: Substring) -> Substring {
        var s = text.startIndex
        var e = text.endIndex
        while s < e, text[s] == " " || text[s] == "\t" { s = text.index(after: s) }
        while e > s {
            let prev = text.index(before: e)
            guard text[prev] == " " || text[prev] == "\t" else {
                break
            }
            e = prev
        }
        return text[s ..< e]
    }

    // MARK: Common Media Types

    /// `text/plain; charset=utf-8`.
    public static let plainText = Self(
        uncheckedType: "text",
        subtype: "plain",
        charset: "utf-8"
    )
    /// `text/html; charset=utf-8`.
    public static let html = Self(
        uncheckedType: "text",
        subtype: "html",
        charset: "utf-8"
    )
    /// `application/json; charset=utf-8`.
    public static let json = Self(
        uncheckedType: "application",
        subtype: "json",
        charset: "utf-8"
    )
    /// `application/problem+json` (RFC 9457).
    public static let problemJSON = Self(
        uncheckedType: "application",
        subtype: "problem+json"
    )
    /// `text/event-stream` (WHATWG Server-Sent Events).
    public static let eventStream = Self(
        uncheckedType: "text",
        subtype: "event-stream"
    )
    /// `application/octet-stream`.
    public static let octetStream = Self(
        uncheckedType: "application",
        subtype: "octet-stream"
    )
    /// `application/x-www-form-urlencoded`.
    public static let formURLEncoded = Self(
        uncheckedType: "application",
        subtype: "x-www-form-urlencoded"
    )

    private init(uncheckedType: String, subtype: String, charset: String? = nil) {
        self.type = uncheckedType
        self.subtype = subtype
        self.parameters = charset.map { ["charset": $0] } ?? [:]
    }
}
