//
//  HostValidationZeroAllocTests.swift
//  HTTP1Tests
//
//  TDD verification for Strategy 14 (Tofte & Talpin 1997 borrowed-view validation):
//  - `isValidHostValue` and `absoluteTargetMatchesHost` operate directly over borrowed UTF-8
//    views without allocating `Array(value.utf8)` or lowercased prefix `String`s.
//

import HTTPCore
import Testing

@testable import HTTP1

@Suite("Zero-copy Host validation (borrowed UTF-8)")
struct HostValidationZeroAllocTests {
    @Test("isValidHostValue accepts valid hostnames, IPv4, IPv6, and ports, and rejects smuggling")
    func hostValidationEdgeCases() {
        let valid = [
            "",
            "localhost",
            "localhost:8080",
            "example.com",
            "sub.example.com:443",
            "127.0.0.1:65535",
            "[::1]",
            "[::1]:8080",
            "[2001:db8::1]:443",
            "example.com:0"
        ]
        for host in valid {
            #expect(RequestParser.isValidHostValue(host), "expected valid: \(host)")
        }

        let invalid = [
            "evil@good.com",
            "host name",
            "example.com/path",
            "example.com?q=1",
            "example.com#frag",
            "example.com:99999",
            "example.com:abc",
            "example.com:80:80",
            ":8080",
            "[]",
            "[::1]extra",
            "[::g]:80",
            "[::1]:65536",
            "example.com:",
            "[::1]:",
            #"host\slash"#
        ]
        for host in invalid {
            #expect(!RequestParser.isValidHostValue(host), "expected invalid: \(host)")
        }
    }

    @Test("absoluteTargetMatchesHost handles origin-form, asterisk-form, and absolute-form URIs")
    func absoluteFormAuthorityMatching() {
        #expect(RequestParser.absoluteTargetMatchesHost(target: "/plaintext", host: "localhost"))
        #expect(RequestParser.absoluteTargetMatchesHost(target: "*", host: "localhost"))
        #expect(
            RequestParser.absoluteTargetMatchesHost(
                target: "http://Example.COM:8080/a?b=1", host: "example.com:8080"
            )
        )
        #expect(
            RequestParser.absoluteTargetMatchesHost(
                target: "HTTPS://API.TEST/v1", host: "api.test"
            )
        )
        #expect(
            !RequestParser.absoluteTargetMatchesHost(
                target: "http://evil.com/a", host: "good.com"
            )
        )
        #expect(
            !RequestParser.absoluteTargetMatchesHost(
                target: "http://user@good.com/a", host: "good.com"
            )
        )
        #expect(
            !RequestParser.absoluteTargetMatchesHost(target: "http:///path", host: "good.com")
        )
    }
}
