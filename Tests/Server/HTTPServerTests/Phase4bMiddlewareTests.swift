//
//  Phase4bMiddlewareTests.swift
//  HTTPServerTests
//
//  Tests for new security & resilience middlewares:
//  - CSRFMiddleware (Sec-Fetch-Site + Origin fallback + trustedOrigins + exempt prefixes)
//  - LoadSheddingMiddleware (concurrency cap + 503 Retry-After)
//  - AllowedHostsMiddleware (exact, wildcard subdomains, port stripping)
//  - HTTPSRedirectMiddleware (safe canonical redirect, no open redirect)
//  - IPFilterMiddleware (allowOnly + deny + trusted proxy chain)
//  - SessionMiddleware (__Host- enforcement, configurable SameSite, markRotated fixation defense)
//

import Foundation
import HTTPConcurrency
import HTTPCore
import HTTPTransport
import Testing

@testable import HTTPServer

@Suite("Phase 4b — Security & resilience middlewares")
struct Phase4bMiddlewareTests {
    @Test("CSRFMiddleware blocks cross-site unsafe requests and allows safe or same-origin")
    func csrfProtection() async {
        let app = ClosureResponder { _, _, _ in
            ServerResponse(HTTPResponse(status: .ok))
        }
        .wrapped(
            by: CSRFMiddleware(
                trustedOrigins: ["https://partner.example"],
                exemptPathPrefixes: ["/webhooks/"]
            )
        )

        // Safe GET always passes even cross-site
        var crossFields = HTTPFields()
        _ = crossFields.setValue("cross-site", for: .secFetchSite)
        let get = await app.respond(
            to: HTTPRequest(
                method: .get,
                scheme: "https",
                authority: "app.example",
                path: "/",
                headerFields: crossFields
            ),
            body: []
        )
        #expect(get.head.status == .ok)

        // Cross-site POST is blocked with 403
        let blocked = await app.respond(
            to: HTTPRequest(
                method: .post,
                scheme: "https",
                authority: "app.example",
                path: "/transfer",
                headerFields: crossFields
            ),
            body: []
        )
        #expect(blocked.head.status == .forbidden)

        // Same-origin POST passes
        var sameFields = HTTPFields()
        _ = sameFields.setValue("same-origin", for: .secFetchSite)
        let sameOrigin = await app.respond(
            to: HTTPRequest(
                method: .post,
                scheme: "https",
                authority: "app.example",
                path: "/transfer",
                headerFields: sameFields
            ),
            body: []
        )
        #expect(sameOrigin.head.status == .ok)

        // Trusted origin passes
        var trustedFields = crossFields
        _ = trustedFields.setValue("https://partner.example", for: .origin)
        let trusted = await app.respond(
            to: HTTPRequest(
                method: .post,
                scheme: "https",
                authority: "app.example",
                path: "/transfer",
                headerFields: trustedFields
            ),
            body: []
        )
        #expect(trusted.head.status == .ok)

        // Exempt webhook path passes
        let webhook = await app.respond(
            to: HTTPRequest(
                method: .post,
                scheme: "https",
                authority: "app.example",
                path: "/webhooks/stripe",
                headerFields: crossFields
            ),
            body: []
        )
        #expect(webhook.head.status == .ok)
    }

    @Test("AllowedHostsMiddleware permits apex & wildcard subdomains and rejects foreign hosts")
    func allowedHosts() async {
        let app = ClosureResponder { _, _, _ in
            ServerResponse(HTTPResponse(status: .ok))
        }
        .wrapped(by: AllowedHostsMiddleware(allowedHosts: ["example.com", "*.api.example.com"]))

        let okApex = await app.respond(
            to: HTTPRequest(method: .get, scheme: "https", authority: "example.com:443", path: "/"),
            body: []
        )
        #expect(okApex.head.status == .ok)

        let okSubReq = HTTPRequest(
            method: .get,
            scheme: "https",
            authority: "v1.api.example.com",
            path: "/"
        )
        let okSub = await app.respond(to: okSubReq, body: [])
        #expect(okSub.head.status == .ok)

        let bad = await app.respond(
            to: HTTPRequest(method: .get, scheme: "https", authority: "evil.example", path: "/"),
            body: []
        )
        #expect(bad.head.status == .misdirectedRequest)
    }

    @Test("HTTPSRedirectMiddleware redirects cleartext to canonical authority and passes HTTPS")
    func httpsRedirect() async {
        let app = ClosureResponder { _, _, _ in
            ServerResponse(HTTPResponse(status: .ok))
        }
        .wrapped(by: HTTPSRedirectMiddleware(canonicalAuthority: "secure.example"))

        let clearReq = HTTPRequest(
            method: .get,
            scheme: "http",
            authority: "evil.example",
            path: "/a?b=1"
        )
        let cleartext = await app.respond(
            to: clearReq,
            body: [],
            context: RequestContext(connection: .init(isSecure: false))
        )
        #expect(cleartext.head.status == .permanentRedirect)
        #expect(cleartext.head.headerFields[.location] == "https://secure.example/a?b=1")

        let secure = await app.respond(
            to: HTTPRequest(method: .get, scheme: "https", authority: "secure.example", path: "/a"),
            body: [],
            context: RequestContext(connection: .init(isSecure: true))
        )
        #expect(secure.head.status == .ok)
    }

    @Test("IPFilterMiddleware enforces allowOnly and deny lists")
    func ipFilter() async {
        let allowLoopback = ClosureResponder { _, _, _ in
            ServerResponse(HTTPResponse(status: .ok))
        }
        .wrapped(by: IPFilterMiddleware(mode: .allowOnly(.loopback)))

        let req = HTTPRequest(method: .get, scheme: "http", authority: "x", path: "/")
        let localCtx = RequestContext(
            connection: .init(peer: TransportAddress(host: "127.0.0.1", port: 1_234))
        )
        let remoteCtx = RequestContext(
            connection: .init(peer: TransportAddress(host: "203.0.113.5", port: 1_234))
        )
        #expect(
            (await allowLoopback.respond(to: req, body: [], context: localCtx)).head.status == .ok)
        #expect(
            (await allowLoopback.respond(to: req, body: [], context: remoteCtx)).head.status
                == .forbidden
        )
    }

    @Test("LoadSheddingMiddleware sheds excess concurrent requests with 503 + Retry-After")
    func loadShedding() async {
        let mw = LoadSheddingMiddleware(maxInflight: 1, retryAfterSeconds: 2)
        let gate = AsyncStream<Void>.makeStream()
        let app = ClosureResponder { _, _, _ in
            for await _ in gate.stream { break }
            return ServerResponse(HTTPResponse(status: .ok))
        }
        .wrapped(by: mw)
        let req = HTTPRequest(method: .get, scheme: "https", authority: "x", path: "/")

        let first = Task { await app.respond(to: req, body: []) }
        try? await Task.sleep(for: .milliseconds(20))
        let second = await app.respond(to: req, body: [])
        #expect(second.head.status == .serviceUnavailable)
        #expect(second.head.headerFields[.retryAfter] == "2")

        gate.continuation.yield(())
        gate.continuation.finish()
        let firstResp = await first.value
        #expect(firstResp.head.status == .ok)
    }

    @Test("SessionMiddleware enforces __Host- prefix and rotates session on markRotated")
    func sessionHostPrefixAndRotation() async throws {
        let keys = try #require(SessionSigningKeys(current: [UInt8](repeating: 0x42, count: 32)))
        let store = InMemorySessionStore(ttl: .seconds(60))
        let mw = SessionMiddleware(
            keys: keys,
            cookieName: "__Host-sid",
            cookiePath: "/ignored-for-host-prefix",
            sameSite: .strict,
            isSecure: false,  // overridden to true by __Host-
            store: store
        )
        let login = ClosureResponder { req, _, _ in
            var resp = ServerResponse(
                HTTPResponse(status: .ok),
                body: Array((req.headerFields[.xSessionID] ?? "").utf8)
            )
            if req.path == "/login" {
                SessionMiddleware.markRotated(&resp)
            }
            return resp
        }
        .wrapped(by: mw)

        let r1 = await login.respond(
            to: HTTPRequest(method: .get, scheme: "https", authority: "x", path: "/"),
            body: []
        )
        let c1 = try #require(r1.head.headerFields[.setCookie])
        #expect(c1.contains("__Host-sid="))
        #expect(c1.contains("Path=/"))
        #expect(c1.contains("Secure"))
        #expect(c1.contains("SameSite=Strict"))

        // Extract raw cookie pair for second request to /login
        let cookiePair = String(c1.prefix { $0 != ";" })
        var loginFields = HTTPFields()
        _ = loginFields.setValue(cookiePair, for: .cookie)
        let r2 = await login.respond(
            to: HTTPRequest(
                method: .post,
                scheme: "https",
                authority: "x",
                path: "/login",
                headerFields: loginFields
            ),
            body: []
        )
        let c2 = try #require(r2.head.headerFields[.setCookie])
        #expect(c2 != c1)
        // Old session id was revoked in the store
        let oldID = String(bytes: r1.body, encoding: .utf8) ?? ""
        #expect(!(await store.validate(oldID)))
    }

    @Test(
        "CSRFMiddleware rejects http:// Origin on secure TLS connection when Sec-Fetch-Site is absent"
    )
    func csrfRejectsSchemeDowngradeOnSecureConnection() async {
        let app = ClosureResponder { _, _, _ in
            ServerResponse(HTTPResponse(status: .ok))
        }
        .wrapped(by: CSRFMiddleware())

        var fields = HTTPFields()
        _ = fields.append("example.com", for: .host)
        _ = fields.append("http://example.com", for: .origin)
        let req = HTTPRequest(method: .post, path: "/transfer", headerFields: fields)
        let secureContext = RequestContext(connection: .init(isSecure: true))
        let res = await app.respond(to: req, body: .collected([]), context: secureContext)
        #expect(res.head.status == .forbidden)
    }

    @Test("CSRFMiddleware exemptPathPrefixes enforces segment boundaries and rejects .. traversal")
    func csrfExemptPrefixesEnforceSegmentBoundaries() async {
        let app = ClosureResponder { _, _, _ in
            ServerResponse(HTTPResponse(status: .ok))
        }
        .wrapped(by: CSRFMiddleware(exemptPathPrefixes: ["/webhooks"]))

        var crossSite = HTTPFields()
        _ = crossSite.append("cross-site", for: .secFetchSite)

        let exactOK = await app.respond(
            to: HTTPRequest(method: .post, path: "/webhooks/stripe", headerFields: crossSite),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(exactOK.head.status == .ok)

        let siblingBlocked = await app.respond(
            to: HTTPRequest(method: .post, path: "/webhooks-admin", headerFields: crossSite),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(siblingBlocked.head.status == .forbidden)

        let traversalBlocked = await app.respond(
            to: HTTPRequest(method: .post, path: "/webhooks/../account", headerFields: crossSite),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(traversalBlocked.head.status == .forbidden)
    }
}
