//
//  RequestLineConformanceRegressionTests.swift
//  HTTP1Tests
//
//  Regressions for request-head behaviours corrected after differential testing against al std/http
//  (RFC 9112 §2.2, §2.3, §3.2 and RFC 9110 §5.6.1.2).
//

import HTTPCore
import Testing

@testable import HTTP1

@Suite("RFC 9112 §2.2/§2.3/§3.2 — conformance regressions (differential with al std/http)")
struct RequestLineConformanceRegressionTests {
    private func head(_ string: String) throws(HTTP1ParseError) -> RequestHead {
        let bytes = Array(string.utf8)
        var outcome: Result<RequestHead, HTTP1ParseError> = .failure(.malformedRequestLine)
        bytes.withUnsafeBytes { raw in
            var reader = ByteReader(raw)
            do {
                outcome = .success(try RequestParser.parseHead(&reader, limits: .default))
            }
            catch let parseError as HTTP1ParseError {
                outcome = .failure(parseError)
            }
            catch {
                Issue.record("unexpected error \(error)")
            }
        }
        return try outcome.get()
    }

    @Test("HTTP/1.2 is handled as HTTP/1.1, so the mandatory Host rule still applies")
    func minorAboveOneIsHTTP11() throws {
        #expect(try head("GET / HTTP/1.2\r\nHost: a\r\n\r\n").version == .http11)
        #expect(throws: HTTP1ParseError.invalidHost) { try head("GET / HTTP/1.9\r\n\r\n") }
    }

    @Test(
        "a major version other than 1 is refused", arguments: ["HTTP/2.0", "HTTP/0.9", "HTTP/3.1"])
    func otherMajorIsRefused(_ version: String) {
        #expect(throws: HTTP1ParseError.unsupportedVersion) {
            try head("GET / \(version)\r\nHost: a\r\n\r\n")
        }
    }

    @Test(
        "a request-target with a fragment or a non-ASCII octet is refused",
        arguments: ["/a#frag", "/\u{e9}", "/a\u{80}"])
    func targetCharacters(_ target: String) {
        #expect(throws: HTTP1ParseError.invalidTarget) {
            try head("GET \(target) HTTP/1.1\r\nHost: a\r\n\r\n")
        }
    }

    @Test("one leading empty line before the request-line is ignored, two are not")
    func leadingEmptyLine() throws {
        #expect(try head("\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n").request.path == "/")
        #expect(throws: HTTP1ParseError.self) {
            try head("\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n")
        }
    }

    @Test("Transfer-Encoding ignores empty list elements but refuses a second coding")
    func transferEncodingListElements() throws {
        let prefix = "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: "
        for value in ["chunked", "chunked,", ", chunked", " ,chunked, ,", "CHUNKED"] {
            #expect(try head(prefix + value + "\r\n\r\n").framing == .chunked, "\(value)")
        }
        for value in [
            "gzip, chunked", "chunked, gzip", "chunked, chunked", ",", "", "xchunked", "chunked;q=1"
        ] {
            #expect(throws: HTTP1ParseError.unsupportedTransferEncoding, "\(value)") {
                try head(prefix + value + "\r\n\r\n")
            }
        }
    }

    @Test("Host is validated for HTTP/1.0 too: an invalid value or a second Host line is refused")
    func hostIsValidatedForEveryVersion() {
        for host in ["exa\u{95}ple.com", "a`b", "a|b", "a%zz", "a%2", "a b"] {
            #expect(throws: HTTP1ParseError.invalidHost, "\(host)") {
                try head("GET / HTTP/1.0\r\nHost: \(host)\r\n\r\n")
            }
        }
        #expect(throws: HTTP1ParseError.invalidHost) {
            try head("GET / HTTP/1.0\r\nHost: a\r\nHost: a\r\n\r\n")
        }
        #expect(throws: Never.self) { try head("GET / HTTP/1.0\r\nHost: a%2eb\r\n\r\n") }
    }
}
