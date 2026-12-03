//
//  AemiJSONBodyEncoder.swift
//  HTTPServer
//
//  Ready-made BodyEncoder backed by AemiJSON — zero Foundation dependency, fast UTF-8 encoding
//  directly to [UInt8]. Plugs straight into ServerResponse.encoded(_:using:).
//

public import AemiJSON
public import HTTPCore

/// Encodes any Encodable value to application/json bytes via AemiJSON.JSONEncoder.
public struct AemiJSONBodyEncoder<Value: Encodable & Sendable>: BodyEncoder {
    /// The Content-Type header value (defaults to "application/json; charset=utf-8").
    public let contentType: String

    /// Encoder formatting and key-ordering options.
    public let options: JSONEncodingOptions

    /// Creates an encoder with options and contentType.
    public init(
        options: JSONEncodingOptions = .rfc8259,
        contentType: String = "application/json; charset=utf-8"
    ) {
        self.options = options
        self.contentType = contentType
    }

    /// Encodes value directly to UTF-8 JSON bytes.
    public func encode(_ value: Value) throws -> [UInt8] {
        var encoder = AemiJSON.JSONEncoder()
        encoder.options = options
        return try encoder.encodeToBytes(value)
    }
}
