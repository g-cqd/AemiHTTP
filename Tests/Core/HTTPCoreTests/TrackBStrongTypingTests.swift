//
//  TrackBStrongTypingTests.swift
//  HTTPCoreTests
//
//  Tests for Track B strong domain value types, ~Copyable SecretBytes, and HTTPFields presence mask.
//

import HTTPCore
import Testing

@Suite("Track B — Strong HTTP value types, SecretBytes, and HTTPFields Bloom mask")
struct TrackBStrongTypingTests {
    @Test("HTTPMediaType parses essence, parameters, and wildcard matching")
    func mediaType() throws {
        let parsed = try #require(
            HTTPMediaType(parsing: "Application/JSON; Charset=\"utf-8\"; Version=1")
        )
        #expect(parsed.type == "application")
        #expect(parsed.subtype == "json")
        #expect(parsed.essence == "application/json")
        #expect(parsed.charset == "utf-8")
        #expect(parsed.matches(.json))
        let anyApp = try #require(HTTPMediaType(type: "application", subtype: "*"))
        #expect(parsed.matches(anyApp))
        #expect(!parsed.matches(.plainText))
    }

    @Test("HTTPETag parses strong/weak tags and obeys RFC 9110 §8.8.3.2 comparison")
    func etagComparison() throws {
        let strongA = try #require(HTTPETag(parsing: "\"v1\""))
        let strongB = try #require(HTTPETag.strong("v1"))
        let weakA = try #require(HTTPETag(parsing: "W/\"v1\""))
        #expect(strongA.strongEquals(strongB))
        #expect(!strongA.strongEquals(weakA))
        #expect(strongA.weakEquals(weakA))
        #expect(weakA.description == "W/\"v1\"")
        #expect(HTTPETag(parsing: "unquoted") == nil)
    }

    @Test("HTTPOriginValue normalizes case and default ports and rejects paths")
    func originParsing() throws {
        let a = try #require(HTTPOriginValue(parsing: "HTTPS://App.Example:443"))
        let b = try #require(HTTPOriginValue(scheme: "https", host: "app.example"))
        #expect(a == b)
        #expect(a.description == "https://app.example")
        let custom = try #require(HTTPOriginValue(parsing: "http://[::1]:8080"))
        #expect(custom.host == "[::1]")
        #expect(custom.port == 8_080)
        #expect(HTTPOriginValue(parsing: "https://app.example/path") == nil)
    }

    @Test("SecretBytes wipes caller array on take and compares in constant time")
    func secretBytesRAII() {
        var raw: [UInt8] = [1, 2, 3, 4]
        let secretA = SecretBytes(taking: &raw)
        #expect(raw.isEmpty)
        let secretB = SecretBytes(copying: [1, 2, 3, 4])
        let secretC = SecretBytes(copying: [1, 2, 3, 5])
        let equalAB = secretA.constantTimeEquals(secretB)
        let equalAC = secretA.constantTimeEquals(secretC)
        #expect(equalAB)
        #expect(!equalAC)
        let first = secretA.withSpan { span in span[0] }
        #expect(first == 1)
    }

    @Test("HTTPFields presence Bloom mask stays coherent across append, setValue, and removeAll")
    func fieldsPresenceMask() {
        var fields = HTTPFields()
        #expect(!fields.contains(.contentType))
        #expect(fields[.contentType] == nil)
        _ = fields.append("text/plain", for: .contentType)
        _ = fields.append("gzip", for: .contentEncoding)
        #expect(fields.contains(.contentType))
        #expect(fields[.contentType] == "text/plain")
        _ = fields.setValue("application/json", for: .contentType)
        #expect(fields[.contentType] == "application/json")
        fields.removeAll(named: .contentType)
        #expect(!fields.contains(.contentType))
        #expect(fields[.contentType] == nil)
        #expect(fields.contains(.contentEncoding))
    }
}
