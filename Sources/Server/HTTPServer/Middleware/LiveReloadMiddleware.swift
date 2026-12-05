//
//  LiveReloadMiddleware.swift
//  HTTPServer
//
//  Development live-reload middleware backed by ``WebSocketHub``. Injects a minimal WebSocket
//  client snippet before `</body>` on `text/html` responses so any call to
//  ``LiveReloadMiddleware/notifyReload(changedPath:)`` (driven by `AemiIO.FileWatcher` or
//  `KqueueWatcher`) triggers instant browser reload without polling.
//

public import HTTPCore
internal import WebSocket

/// Injects a live-reload WebSocket listener into HTML responses and broadcasts reload events.
public struct LiveReloadMiddleware: HTTPMiddleware {
    /// The WebSocket topic name inside ``hub``.
    public static let topic = "__aemi_livereload"

    /// The endpoint path serving the live-reload WebSocket upgrade.
    public let endpointPath: String

    /// The broadcast hub driving connected browser tabs.
    public let hub: WebSocketHub

    private let snippet: [UInt8]

    /// Creates live-reload middleware wired to `hub` and `endpointPath`.
    public init(
        hub: WebSocketHub = WebSocketHub(),
        endpointPath: String = "/__livereload"
    ) {
        self.hub = hub
        self.endpointPath = endpointPath
        // Dev-only live-reload helper: uses wss:// on HTTPS origins and ws:// only on local HTTP.
        // nosemgrep: javascript.lang.security.detect-insecure-websocket.detect-insecure-websocket
        let js = """
            <script>(function(){var p=location.protocol==="https:"?"wss://":"ws://";            var ws=new WebSocket(p+location.host+"\(endpointPath)");            ws.onmessage=function(){location.reload();};})();</script>
            """
        self.snippet = Array(js.utf8)
    }

    /// A ready-made ``Route`` registering the live-reload WebSocket endpoint on ``endpointPath``.
    ///
    /// Pass `isOriginAllowed` to match the local development origin (browsers send `Origin` on
    /// WebSocket upgrades; by default permits `http://127.0.0.1*`, `http://localhost*`, and `http://[::1]*`).
    public func webSocketRoute(
        isOriginAllowed: @escaping @Sendable (String?) -> Bool = Self.isLocalDevOrigin
    ) -> Route {
        Route.webSocket(
            endpointPath,
            hub: hub,
            topic: Self.topic,
            isOriginAllowed: isOriginAllowed
        ) { _ in [] }
    }

    /// Broadcasts a reload message to every connected browser tab.
    public func notifyReload(changedPath: String = "") {
        hub.publish(.text("reload:\(changedPath)"), to: Self.topic)
    }

    /// Default origin policy for dev live-reload: localhost / loopback origins only.
    public static func isLocalDevOrigin(_ origin: String?) -> Bool {
        guard let origin else {
            return true
        }
        guard let parsed = HTTPOriginValue(parsing: origin) else {
            return false
        }
        return parsed.host == "localhost" || parsed.host == "127.0.0.1" || parsed.host == "[::1]"
    }

    /// Injects the live-reload script into uncompressed `text/html` responses.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        var response = await next.respond(to: request, body: body, context: context)
        guard response.head.status == .ok,
            response.stream == nil,
            !response.body.isEmpty,
            !response.head.headerFields.contains(.contentEncoding),
            let contentType = response.head.headerFields[.contentType],
            contentType.lowercased().hasPrefix("text/html")
        else {
            return response
        }
        response.body = inject(snippet, into: response.body)
        _ = response.head.headerFields.setValue(String(response.body.count), for: .contentLength)
        return response
    }

    private func inject(_ script: [UInt8], into html: [UInt8]) -> [UInt8] {
        let marker = Array("</body>".utf8)
        if let pos = lastCaseInsensitiveMatch(marker, in: html) {
            var result: [UInt8] = []
            result.reserveCapacity(html.count + script.count)
            result.append(contentsOf: html[..<pos])
            result.append(contentsOf: script)
            result.append(contentsOf: html[pos...])
            return result
        }
        var result = html
        result.append(contentsOf: script)
        return result
    }

    private func lastCaseInsensitiveMatch(_ needle: [UInt8], in haystack: [UInt8]) -> Int? {
        guard !needle.isEmpty, haystack.count >= needle.count else {
            return nil
        }
        var idx = haystack.count - needle.count
        while idx >= 0 {
            var matched = true
            for j in 0 ..< needle.count {
                var b = haystack[idx + j]
                if b >= 0x41, b <= 0x5A { b &+= 0x20 }
                if b != needle[j] {
                    matched = false
                    break
                }
            }
            if matched {
                return idx
            }
            if idx == 0 {
                break
            }
            idx -= 1
        }
        return nil
    }
}
