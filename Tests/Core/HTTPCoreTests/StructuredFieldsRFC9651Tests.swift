import HTTPCore
import Testing

@Suite("RFC 9651 — Structured Field Dates & Display Strings")
struct StructuredFieldsRFC9651Tests {
    @Test("parses and serializes RFC 9651 Dates (@seconds) including negative & boundary values")
    func datesRoundTrip() throws {
        let cases: [(String, Int64)] = [
            ("@1659578233", 1_659_578_233),
            ("@0", 0),
            ("@-1659578233", -1_659_578_233),
            ("@999999999999999", 999_999_999_999_999),
            ("@-999999999999999", -999_999_999_999_999)
        ]
        for (wire, expected) in cases {
            let item = try StructuredFields.parseItem(wire)
            #expect(item.bareItem == .date(expected))
            let reserialized = try StructuredFields.serialize(item)
            #expect(reserialized == wire)
        }
    }

    @Test("rejects malformed or out-of-range RFC 9651 Dates")
    func invalidDatesRejected() {
        #expect(throws: StructuredFields.ParseError.invalidDate) {
            _ = try StructuredFields.parseItem("@")
        }
        #expect(throws: StructuredFields.ParseError.invalidDate) {
            _ = try StructuredFields.parseItem("@1659578233.5")
        }
        #expect(throws: StructuredFields.ParseError.invalidDate) {
            _ = try StructuredFields.parseItem("@+123")
        }
        #expect(throws: StructuredFields.ParseError.integerOutOfRange) {
            _ = try StructuredFields.parseItem("@1000000000000000")
        }
        #expect(throws: StructuredFields.SerializeError.integerOutOfRange) {
            _ = try StructuredFields.serialize(StructuredFields.Item(.date(1_000_000_000_000_000)))
        }
    }

    @Test("parses and serializes RFC 9651 Display Strings (UTF-8 + lowercase %xx escapes)")
    func displayStringsRoundTrip() throws {
        // RFC 9651 §3.3.8 example: %"f%c3%bc%c3%bc" -> "füü"
        let item = try StructuredFields.parseItem(#"%"f%c3%bc%c3%bc""#)
        #expect(item.bareItem == .displayString("füü"))
        #expect(try StructuredFields.serialize(item) == #"%"f%c3%bc%c3%bc""#)

        // Quotes, percent signs, controls, CJK, and emoji
        let original = "100% \"café\" 日本語 🚀\n"
        let wire = try StructuredFields.serialize(
            StructuredFields.Item(.displayString(original))
        )
        #expect(wire.hasPrefix(#"%""#))
        #expect(wire.contains("%25"))
        #expect(wire.contains("%22"))
        #expect(wire.contains("%0a"))
        let reparsed = try StructuredFields.parseItem(wire)
        #expect(reparsed.bareItem == .displayString(original))
    }

    @Test("rejects uppercase hex, raw non-ASCII, invalid UTF-8, and surrogates in Display Strings")
    func invalidDisplayStringsRejected() {
        // Uppercase hex is explicitly forbidden by RFC 9651 §4.2.10
        #expect(throws: StructuredFields.ParseError.invalidDisplayString) {
            _ = try StructuredFields.parseItem(#"%"%C3%BC""#)
        }
        // Truncated escape
        #expect(throws: StructuredFields.ParseError.invalidDisplayString) {
            _ = try StructuredFields.parseItem(#"%"%c""#)
        }
        // Invalid UTF-8 byte 0xff
        #expect(throws: StructuredFields.ParseError.invalidDisplayString) {
            _ = try StructuredFields.parseItem(#"%"%ff""#)
        }
        // UTF-16 surrogate U+D800 (%ed%a0%80)
        #expect(throws: StructuredFields.ParseError.invalidDisplayString) {
            _ = try StructuredFields.parseItem(#"%"%ed%a0%80""#)
        }
        // Overlong 2-byte ASCII (%c0%af)
        #expect(throws: StructuredFields.ParseError.invalidDisplayString) {
            _ = try StructuredFields.parseItem(#"%"%c0%af""#)
        }
        // Raw non-ASCII byte without percent-encoding
        #expect(throws: StructuredFields.ParseError.invalidDisplayString) {
            _ = try StructuredFields.parseItem(#"%"café""#)
        }
        // Unterminated
        #expect(throws: StructuredFields.ParseError.unterminatedDisplayString) {
            _ = try StructuredFields.parseItem(#"%"hello"#)
        }
    }

    @Test("Dates and Display Strings work inside Dictionaries, Lists, Inner Lists, and Parameters")
    func nestedRFC9651Structures() throws {
        let dict = try StructuredFields.parseDictionary(
            #"created=@1700000000;label=%"h%c3%a9llo", items=(@1 %"ok");at=@42"#
        )
        #expect(dict.count == 2)
        if case .item(let first) = dict[0].value {
            #expect(first.bareItem == .date(1_700_000_000))
            #expect(first.parameters["label"] == .displayString("héllo"))
        }
        else {
            Issue.record("expected item")
        }
        let wire = try StructuredFields.serialize(dictionary: dict)
        #expect(wire == #"created=@1700000000;label=%"h%c3%a9llo", items=(@1 %"ok");at=@42"#)
    }
}
