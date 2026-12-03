//
//  RouterPathComponentsTests.swift
//  HTTPServerTests
//
//  `Router.pathComponents(of:)` splits the request path on every request head, so its ASCII case scans
//  UTF-8 bytes rather than segmenting `Character`s. These pin it to the `Character` split it replaced
//  — the reference below — on ordinary targets and on the non-ASCII inputs where the two could
//  diverge (an HTTP/2 or HTTP/3 `:path` is not limited to ASCII).
//

import Testing

@testable import HTTPServer

@Suite("Routing — path component split")
struct RouterPathComponentsTests {
    /// The `Character`-based split the byte scan must reproduce exactly.
    private static func reference(_ path: String) -> [Substring] {
        path.prefix { $0 != "?" && $0 != "#" }.split(separator: "/")
    }

    /// Ordinary targets, then the non-ASCII inputs: the fallback, and the cuts a combining mark moves.
    static let paths: [String] = [
        "", "/", "//", "/plaintext", "/hello/world", "/hello/world/", "//a//b//", "a/b",
        "/a%20b/c", "/a?b/c", "/a/b?", "?", "/a#frag/x", "#", "/?/x", "/a?b#c", "/a#b?c",
        "/x/../y", "/a\r\nb/c", "/é/x", "/café?q=1", "/a/\u{301}b", "/a?\u{301}b/c",
        "/a#\u{301}b/c", "/a/b\u{301}?x/y", "/\u{1F600}/x", "/a?b/\u{301}c"
    ]

    @Test("matches the Character split", arguments: paths)
    func matchesReference(_ path: String) {
        #expect(Router.pathComponents(of: path) == Self.reference(path))
    }
}
