//
//  ProtocolSecurityHardeningTests.swift
//  HTTPCoreTests
//
//  Regression tests for Phase 1b protocol security hardening:
//  - RFC 9113 §8.3.1 / RFC 9114 §4.3.1 / CVE-2021-33197: :authority vs Host consistency and syntax
//  - RFC 9113 §8.2.2: forbidden connection-specific fields & invalid values in trailers
//

import HTTPCore
import Testing

@Suite("Protocol security — RequestMapper authority/Host & trailers")
struct ProtocolSecurityHardeningTests {
    private struct Malformed: Error, Equatable {
        let reason: String
    }

    private func map(_ fields: [HeaderField]) throws(Malformed) -> HTTPRequest {
        try RequestMapper.makeRequest(from: fields) { Malformed(reason: $0) }.request
    }

    @Test("matching :authority and Host (case-insensitive) succeed")
    func matchingAuthorityAndHost() throws {
        let req = try map([
            HeaderField(name: ":method", value: "GET"),
            HeaderField(name: ":scheme", value: "https"),
            HeaderField(name: ":authority", value: "Example.COM:8443"),
            HeaderField(name: ":path", value: "/"),
            HeaderField(name: "host", value: "example.com:8443")
        ])
        #expect(req.authority == "Example.COM:8443")
    }

    @Test("mismatched :authority and Host are rejected (CVE-2021-33197)")
    func mismatchedAuthorityAndHostRejected() {
        #expect(throws: Malformed.self) {
            _ = try map([
                HeaderField(name: ":method", value: "GET"),
                HeaderField(name: ":scheme", value: "https"),
                HeaderField(name: ":authority", value: "good.example"),
                HeaderField(name: ":path", value: "/"),
                HeaderField(name: "host", value: "evil.example")
            ])
        }
    }

    @Test(
        "malformed :authority values (userinfo, path delimiters, bad port) are rejected",
        arguments: [
            "user@example.com",
            "example.com/path",
            "example.com?q=1",
            "example.com:99999",
            "example.com:abc",
            "[::1]extra"
        ]
    )
    func malformedAuthorityRejected(_ bad: String) {
        #expect(throws: Malformed.self) {
            _ = try map([
                HeaderField(name: ":method", value: "GET"),
                HeaderField(name: ":scheme", value: "https"),
                HeaderField(name: ":authority", value: bad),
                HeaderField(name: ":path", value: "/")
            ])
        }
    }

    @Test("connection-specific headers and control bytes in trailers are rejected")
    func trailersRejectForbiddenAndControls() {
        #expect(throws: Malformed.self) {
            try RequestMapper.validateTrailers([
                HeaderField(name: "transfer-encoding", value: "chunked")
            ]) { Malformed(reason: $0) }
        }
        #expect(throws: Malformed.self) {
            try RequestMapper.validateTrailers([
                HeaderField(name: "x-trailer", value: "ok\r\nevil: 1")
            ]) { Malformed(reason: $0) }
        }
    }
}
