//
//  SanitizedRequestBloomTests.swift
//  HTTPCoreTests
//
//  TDD verification for combined Bloom-mask ingress rejection in `SanitizedRequest`
//  (Bloom, CACM 1970): verifies that clean requests skip all per-field stripping loops while
//  every field in `HTTPFieldName.serverAsserted` is still removed reliably.
//

import Testing

@testable import HTTPCore

@Suite("SanitizedRequest — combined Bloom presence mask (Bloom 1970)")
struct SanitizedRequestBloomTests {
    @Test("serverAssertedMask contains every server-asserted field presence bit")
    func maskCoversEveryServerAssertedField() {
        for field in HTTPFieldName.serverAsserted {
            #expect(HTTPFieldName.serverAssertedMask & field.presenceBit != 0)
        }
    }

    @Test("clean requests pass through unchanged and spoofed fields are stripped")
    func stripsOnlyServerAssertedFields() {
        var clean = HTTPFields()
        _ = clean.append("localhost", for: .host)
        _ = clean.append("identity", for: .acceptEncoding)
        let cleanReq = HTTPRequest(method: .get, path: "/ok", headerFields: clean)
        #expect(SanitizedRequest(cleanReq).request.headerFields == clean)

        for asserted in HTTPFieldName.serverAsserted {
            var spoofed = clean
            _ = spoofed.append("forged", for: asserted)
            let stripped = SanitizedRequest(
                HTTPRequest(method: .get, path: "/ok", headerFields: spoofed)
            )
            .request
            #expect(!stripped.headerFields.contains(asserted))
            #expect(stripped.headerFields[.host] == "localhost")
            #expect(stripped.headerFields[.acceptEncoding] == "identity")
        }
    }
}
