//
//  AemiJSONBodyDecoder.swift
//  HTTPServer
//
//  Ready-made BodyDecoder backed by AemiJSON — zero Foundation dependency, fast UTF-8 decoding
//  directly from [UInt8]. Plugs straight into RequestBody.decode(using:for:).
//

public import AemiJSON
public import HTTPCore

/// Decodes an application/json request body into a Decodable value via AemiJSON.JSONDecoder.
public struct AemiJSONBodyDecoder<Value: Decodable & Sendable>: BodyDecoder {
    /// Decoder parsing options.
    public let options: JSONParseOptions

    /// Creates a decoder with options.
    public init(options: JSONParseOptions = .strict) {
        self.options = options
    }

    /// Decodes body as UTF-8 JSON into Value.
    public func decode(_ body: [UInt8], contentType _: String?) throws -> Value {
        var decoder = AemiJSON.JSONDecoder()
        decoder.options = options
        return try decoder.decode(Value.self, from: body)
    }
}
