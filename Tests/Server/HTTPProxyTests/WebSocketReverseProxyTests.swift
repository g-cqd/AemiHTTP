//
//  WebSocketReverseProxyTests.swift
//  HTTPProxyTests
//
//  Gap G3 / ADR 0020 end-to-end tests:
//  1. HTTP/1.1 `Upgrade: websocket` byte-tunneling through a `staticDir`-free `ServiceStackRuntime`
//     with mixed per-route `Host` policies, verified across two distinct WebSocket echo backends
//     (text + binary frames + clean Close handshake).
//  2. Upstream rejection forwarding (`403 Forbidden` on disallowed Origin).
//  3. HTTP/2 RFC 8441 Extended CONNECT (`:protocol: websocket`) through `HTTPServer` +
//     `ReverseProxyResponder` translated to HTTP/1.1 `Upgrade: websocket` upstream, verifying
//     `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`, `200 OK`, bidirectional WebSocket echo over HTTP/2
//     DATA frames, and clean teardown.
//

import Foundation
import HPACK
import HTTPClient
import HTTPCore
import HTTPProxy
import HTTPServer
import HTTPTestSupport
import HTTPTransport
import Testing
import WebSocket

@testable import HTTP2

@Suite("WebSocket reverse-proxy tunneling (G3 / ADR 0020)", .realNetwork, .serialized)
struct WebSocketReverseProxyTests {
    private static var posixBackbone: TransportBackbone {
        #if canImport(Darwin)
            .posixKqueue
        #else
            .posixEpoll
        #endif
    }

    /// Minimal WebSocket echo handler prefixing every text message with `label`.
    private struct PrefixedEchoHandler: WebSocketHandler {
        let label: String
        let allowedOrigin: String?

        func isOriginAllowed(_ origin: String?) -> Bool {
            guard let allowedOrigin else {
                return true
            }
            return origin == allowedOrigin
        }

        func handle(_ event: WebSocketConnection.Event) async -> [WebSocketAction] {
            switch event {
                case .message(opcode: .text, let payload):
                    let text = String(bytes: payload, encoding: .utf8) ?? ""
                    return [.sendText("\(label):\(text)")]
                case .message(opcode: .binary, payload: let data):
                    return [.sendBinary(Array("\(label):".utf8) + data)]
                case .close:
                    return [.close(.normalClosure, reason: "bye")]
                default:
                    return []
            }
        }
    }

    /// Starts an HTTP/1.1 server exposing a WebSocket echo route at `path`.
    private static func startWebSocketBackend(
        path: String,
        label: String,
        allowedOrigin: String? = nil
    ) async throws -> (port: UInt16, shutdown: @Sendable () async -> Void) {
        let transport = try TransportFactory.make(
            TransportConfiguration(host: "127.0.0.1", port: 0, backbone: posixBackbone)
        )
        let handler = PrefixedEchoHandler(label: label, allowedOrigin: allowedOrigin)
        let server = HTTPServer(
            transport: transport,
            responder: Router {
                Route.webSocket(path, handler: handler)
            }
        )
        let task = Task { try? await server.run() }
        var port: UInt16 = 0
        for _ in 0 ..< 200 {
            port = transport.boundPort
            if port != 0 { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(port != 0)
        return (
            port,
            {
                await server.shutdown(within: .milliseconds(200))
                task.cancel()
            }
        )
    }

    /// Returns `true` when an HTTP/2 SETTINGS payload contains `ENABLE_CONNECT_PROTOCOL (0x0008) = 1`.
    private static func advertisesEnableConnectProtocol(_ payload: [UInt8]) -> Bool {
        var idx = 0
        while idx + 6 <= payload.count {
            let id = (UInt16(payload[idx]) << 8) | UInt16(payload[idx + 1])
            let val =
                (UInt32(payload[idx + 2]) << 24)
                | (UInt32(payload[idx + 3]) << 16)
                | (UInt32(payload[idx + 4]) << 8)
                | UInt32(payload[idx + 5])
            if id == 0x0008, val == 1 {
                return true
            }
            idx += 6
        }
        return false
    }

    /// Encodes a masked RFC 6455 client frame (< 126 bytes payload).
    private static func maskedClientFrame(
        opcode: WebSocketOpcode,
        payload: [UInt8]
    ) -> [UInt8] {
        let mask: [UInt8] = [0x12, 0x34, 0x56, 0x78]
        var wire: [UInt8] = [0x80 | opcode.rawValue, 0x80 | UInt8(payload.count)]
        wire += mask
        for (index, byte) in payload.enumerated() {
            wire.append(byte ^ mask[index & 3])
        }
        return wire
    }

    /// Reads from `upgraded` until one complete server WebSocket frame is decoded.
    private static func readNextFrame(
        from upgraded: HTTPClientRawUpgrade,
        buffer: inout [UInt8]
    ) async throws -> WebSocketFrame {
        let decoder = WebSocketFrameDecoder(maxPayloadLength: 65_536, requireMaskedFrames: false)
        while true {
            var consumed = 0
            if !buffer.isEmpty {
                let decoded: WebSocketFrame? = try buffer.withUnsafeBytes { raw in
                    var reader = ByteReader(raw.bytes)
                    let frame = try decoder.nextFrame(&reader)
                    consumed = buffer.count - reader.remaining
                    return frame
                }
                if let decoded {
                    buffer.removeFirst(consumed)
                    return decoded
                }
            }
            guard let chunk = try await upgraded.read() else {
                throw HTTPClientError.connectionClosed
            }
            buffer.append(contentsOf: chunk)
        }
    }

    @Test(
        "HTTP/1.1 Upgrade: websocket tunnels cleanly through routed ServiceStack to multiple backends"
    )
    func http1WebSocketTunnelAcrossRoutes() async throws {
        let apiWS = try await Self.startWebSocketBackend(path: "/ws/events", label: "api")
        let devWS = try await Self.startWebSocketBackend(path: "/hmr", label: "dev")
        defer {
            Task {
                await apiWS.shutdown()
                await devWS.shutdown()
            }
        }

        let json = """
            {
                "sites": [
                    {
                        "name": "ws-proxy",
                        "host": "127.0.0.1",
                        "port": 0,
                        "preserveHost": false,
                        "upstreams": ["http://127.0.0.1:\(devWS.port)"],
                        "pathRoutes": [
                            {
                                "prefix": "/ws",
                                "upstreams": ["http://127.0.0.1:\(apiWS.port)"],
                                "preserveHost": true
                            }
                        ]
                    }
                ]
            }
            """
        let stack = try JSONDecoder().decode(ServiceStack.self, from: Data(json.utf8))
        let runtime = ServiceStackRuntime { _ in
            // Quiet during tests.
        }
        try await runtime.apply(stack)
        defer { Task { await runtime.shutdown(within: .milliseconds(300)) } }

        var proxyPort: UInt16 = 0
        for _ in 0 ..< 200 {
            proxyPort = await runtime.boundPorts()["ws-proxy"] ?? 0
            if proxyPort != 0 { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(proxyPort != 0)

        let client = HTTPClient()
        defer { Task { await client.shutdown() } }

        for (path, expectedPrefix) in [("/ws/events", "api"), ("/hmr", "dev")] {
            let key = "dGhlIHNhbXBsZSBub25jZQ=="
            var fields = HTTPFields()
            _ = fields.setValue("Upgrade", for: .connection)
            _ = fields.setValue("websocket", for: .upgrade)
            _ = fields.setValue(key, for: .secWebSocketKey)
            _ = fields.setValue("13", for: .secWebSocketVersion)
            let upgradeReq = HTTPRequest(
                method: .get,
                scheme: "http",
                authority: "127.0.0.1:\(proxyPort)",
                path: path,
                headerFields: fields
            )
            guard case .upgraded(let tunnel) = try await client.openRawUpgrade(upgradeReq) else {
                Issue.record("expected 101 Switching Protocols for \(path)")
                return
            }
            #expect(tunnel.response.status == .switchingProtocols)
            let expectedAccept = WebSocketHandshake.accept(for: key)
            #expect(tunnel.response.headerFields[.secWebSocketAccept] == expectedAccept)

            var buf = tunnel.initialBytes
            let textFrame = Self.maskedClientFrame(opcode: .text, payload: Array("hello".utf8))
            try await tunnel.write(textFrame)
            let textReply = try await Self.readNextFrame(from: tunnel, buffer: &buf)
            #expect(textReply.opcode == .text)
            #expect(String(bytes: textReply.payload, encoding: .utf8) == "\(expectedPrefix):hello")

            try await tunnel.write(Self.maskedClientFrame(opcode: .binary, payload: [0xCA, 0xFE]))
            let binReply = try await Self.readNextFrame(from: tunnel, buffer: &buf)
            #expect(binReply.opcode == .binary)
            #expect(binReply.payload == Array("\(expectedPrefix):".utf8) + [0xCA, 0xFE])

            // Close frame (1000 normal closure) -> echo close and tear down cleanly.
            try await tunnel.write(Self.maskedClientFrame(opcode: .close, payload: [0x03, 0xE8]))
            let closeReply = try await Self.readNextFrame(from: tunnel, buffer: &buf)
            #expect(closeReply.opcode == .close)
            await tunnel.close()
        }
    }

    @Test("HTTP/1.1 WebSocket upgrade forwards upstream 403 rejection verbatim")
    func upstreamRejectionForwarded() async throws {
        let backend = try await Self.startWebSocketBackend(
            path: "/restricted",
            label: "strict",
            allowedOrigin: "https://app.example.test"
        )
        defer { Task { await backend.shutdown() } }

        let proxyTransport = try TransportFactory.make(
            TransportConfiguration(host: "127.0.0.1", port: 0, backbone: Self.posixBackbone)
        )
        let proxyServer = HTTPServer(
            transport: proxyTransport,
            responder: ReverseProxyResponder(
                upstream: ProxyUpstream(host: "127.0.0.1", port: backend.port)
            )
        )
        let proxyTask = Task { try? await proxyServer.run() }
        var proxyPort: UInt16 = 0
        for _ in 0 ..< 200 {
            proxyPort = proxyTransport.boundPort
            if proxyPort != 0 { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(proxyPort != 0)
        defer {
            Task {
                await proxyServer.shutdown(within: .milliseconds(200))
                proxyTask.cancel()
            }
        }

        let client = HTTPClient()
        defer { Task { await client.shutdown() } }

        var fields = HTTPFields()
        _ = fields.setValue("Upgrade", for: .connection)
        _ = fields.setValue("websocket", for: .upgrade)
        _ = fields.setValue("dGhlIHNhbXBsZSBub25jZQ==", for: .secWebSocketKey)
        _ = fields.setValue("13", for: .secWebSocketVersion)
        _ = fields.setValue("https://other.example.test", for: .origin)
        let request = HTTPRequest(
            method: .get,
            scheme: "http",
            authority: "127.0.0.1:\(proxyPort)",
            path: "/restricted",
            headerFields: fields
        )
        let outcome = try await client.openRawUpgrade(request)
        guard case .rejected(let response, _) = outcome else {
            Issue.record("expected upstream 403 rejection")
            return
        }
        #expect(response.status == .forbidden)
    }

    @Test("HTTP/2 RFC 8441 Extended CONNECT translates to HTTP/1.1 WebSocket upstream")
    func http2ExtendedConnectTunnelsToHTTP1WebSocketBackend() async throws {
        let backend = try await Self.startWebSocketBackend(path: "/ws", label: "h2ws")
        defer { Task { await backend.shutdown() } }

        let proxyTransport = try TransportFactory.make(
            TransportConfiguration(host: "127.0.0.1", port: 0, backbone: Self.posixBackbone)
        )
        let proxyServer = HTTPServer(
            transport: proxyTransport,
            responder: MiddlewareChain(
                [DateHeaderMiddleware()],
                terminatingAt: ReverseProxyResponder(
                    upstream: ProxyUpstream(host: "127.0.0.1", port: backend.port)
                )
            )
        )
        let proxyTask = Task { try? await proxyServer.run() }
        var proxyPort: UInt16 = 0
        for _ in 0 ..< 200 {
            proxyPort = proxyTransport.boundPort
            if proxyPort != 0 { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(proxyPort != 0)
        defer {
            Task {
                await proxyServer.shutdown(within: .milliseconds(200))
                proxyTask.cancel()
            }
        }

        // Connect raw h2c (prior knowledge) to the proxy and speak RFC 8441 Extended CONNECT.
        let conn = try await TCPClientConnector.connect(host: "127.0.0.1", port: proxyPort)
        defer { Task { await conn.close() } }

        var writer = HTTP2FrameWriter()
        let preface = Array("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        writer.writeFrame(.settings, flags: [], streamID: .connection, payload: [])
        var hpackEnc = HPACKEncoder(maxDynamicTableSize: 0)
        let connectHeaders = hpackEnc.encode([
            HPACKField(name: ":method", value: "CONNECT"),
            HPACKField(name: ":protocol", value: "websocket"),
            HPACKField(name: ":scheme", value: "http"),
            HPACKField(name: ":authority", value: "app.example.test"),
            HPACKField(name: ":path", value: "/ws"),
            HPACKField(name: "sec-websocket-version", value: "13")
        ])
        writer.writeFrame(
            .headers,
            flags: [.endHeaders],
            streamID: HTTP2StreamID(1),
            payload: connectHeaders
        )
        try await conn.send(preface + writer.drain())

        // Read frames until we see server SETTINGS (with ENABLE_CONNECT_PROTOCOL=1) and stream 1 200 OK.
        let h2Decoder = HTTP2FrameDecoder(maxFrameSize: 16_384)
        var hpackDec = HPACKDecoder(maxDynamicTableSize: 4_096)
        var recvBuf: [UInt8] = []
        var sawEnableConnect = false
        var saw200 = false
        var tunnelData: [UInt8] = []

        func readFrames() async throws -> [HTTP2FrameDecoder.Frame] {
            guard let chunk = try await conn.receive(maxLength: 16_384) else {
                return []
            }
            recvBuf.append(contentsOf: chunk)
            var frames: [HTTP2FrameDecoder.Frame] = []
            var consumed = 0
            try recvBuf.withUnsafeBytes { raw in
                var reader = ByteReader(raw.bytes)
                while let frame = try h2Decoder.nextFrame(&reader) {
                    frames.append(frame)
                }
                consumed = recvBuf.count - reader.remaining
            }
            if consumed > 0 { recvBuf.removeFirst(consumed) }
            return frames
        }

        while !saw200 {
            let frames = try await readFrames()
            #expect(!frames.isEmpty, "proxy closed before answering Extended CONNECT")
            for frame in frames {
                if frame.header.type == .settings, !frame.header.flags.contains(.ack) {
                    if Self.advertisesEnableConnectProtocol(frame.payload) {
                        sawEnableConnect = true
                    }
                    var ack = HTTP2FrameWriter()
                    ack.writeFrame(.settings, flags: [.ack], streamID: .connection, payload: [])
                    try await conn.send(ack.drain())
                }
                else if frame.header.type == .headers, frame.header.streamID == HTTP2StreamID(1) {
                    let fields = try frame.payload.withUnsafeBytes { raw in
                        try hpackDec.decode(raw.bytes)
                    }
                    let status = fields.first { $0.name == ":status" }?.value
                    #expect(status == "200")
                    #expect(!frame.header.flags.contains(.endStream))
                    saw200 = true
                }
                else if frame.header.type == .data, frame.header.streamID == HTTP2StreamID(1) {
                    tunnelData.append(contentsOf: frame.payload)
                }
            }
        }
        #expect(sawEnableConnect, "proxy must advertise SETTINGS_ENABLE_CONNECT_PROTOCOL = 1")

        // Send a masked WebSocket text frame inside an HTTP/2 DATA frame on stream 1!
        var dataWriter = HTTP2FrameWriter()
        let wsMsg = Self.maskedClientFrame(opcode: .text, payload: Array("from-h2".utf8))
        dataWriter.writeFrame(.data, flags: [], streamID: HTTP2StreamID(1), payload: wsMsg)
        try await conn.send(dataWriter.drain())

        let wsDecoder = WebSocketFrameDecoder(maxPayloadLength: 65_536, requireMaskedFrames: false)
        var echoedFrame: WebSocketFrame?
        while echoedFrame == nil {
            if !tunnelData.isEmpty {
                echoedFrame = try tunnelData.withUnsafeBytes { raw in
                    var reader = ByteReader(raw.bytes)
                    return try wsDecoder.nextFrame(&reader)
                }
            }
            if echoedFrame == nil {
                for frame in try await readFrames()
                where frame.header.type == .data && frame.header.streamID == HTTP2StreamID(1) {
                    tunnelData.append(contentsOf: frame.payload)
                }
            }
        }
        let reply = try #require(echoedFrame)
        #expect(reply.opcode == .text)
        #expect(String(bytes: reply.payload, encoding: .utf8) == "h2ws:from-h2")

        // Close tunnel cleanly with WebSocket Close + HTTP/2 END_STREAM.
        var closeWriter = HTTP2FrameWriter()
        let wsClose = Self.maskedClientFrame(opcode: .close, payload: [0x03, 0xE8])
        closeWriter.writeFrame(
            .data,
            flags: [.endStream],
            streamID: HTTP2StreamID(1),
            payload: wsClose
        )
        try await conn.send(closeWriter.drain())
    }
}
