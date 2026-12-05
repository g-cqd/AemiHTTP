import HTTPCore
import Testing

@Suite
struct SSEAndEndpointPolicyTests {
    @Test
    func `SSEDecoder parses multi-line events, BOM, split CRLF, id, and retry`() throws {
        var decoder = SSEDecoder()
        var events: [DecodedSSEEvent] = []
        let bom: [UInt8] = [0xEF, 0xBB, 0xBF]
        let payload = bom + Array("event: custom\r\nid: 42\r\nretry: 1500\r\ndata: line1\r".utf8)
        let tail = Array("\ndata: line2\n\n: comment\ndata: second\n\n".utf8)
        try decoder.feed(payload, into: &events)
        #expect(events.isEmpty)
        try decoder.feed(tail, into: &events)
        #expect(events.count == 2)
        #expect(events[0] == DecodedSSEEvent(name: "custom", data: Array("line1\nline2".utf8)))
        #expect(events[1] == DecodedSSEEvent(name: "message", data: Array("second".utf8)))
        #expect(decoder.lastEventID == "42")
        #expect(decoder.retry == .milliseconds(1_500))
        #expect(decoder.finish() == .complete)
    }

    @Test
    func `SSEDecoder enforces event byte ceiling both whole and split across chunks`() {
        var whole = SSEDecoder(limits: .init(maximumEventBytes: 16))
        var events: [DecodedSSEEvent] = []
        #expect(throws: SSEError.eventTooLarge(limit: 16)) {
            try whole.feed(Array("data: 0123456789abcdef\n\n".utf8), into: &events)
        }
        var split = SSEDecoder(limits: .init(maximumEventBytes: 16))
        #expect(throws: SSEError.eventTooLarge(limit: 16)) {
            try split.feed(Array("data: 012345".utf8), into: &events)
            try split.feed(Array("6789abcdef\n\n".utf8), into: &events)
        }
    }

    @Test
    func `SSEDecoder rejects NUL in id and non-digit retry`() throws {
        var decoder = SSEDecoder()
        var events: [DecodedSSEEvent] = []
        try decoder.feed(Array("id: bad\0id\nretry: 12ms\ndata: ok\n\n".utf8), into: &events)
        #expect(decoder.lastEventID == nil)
        #expect(decoder.retry == nil)
        #expect(events.count == 1)
    }

    @Test
    func `HTTPEndpointPolicy allows https anywhere and http with credentials only on loopback`() {
        #expect(
            HTTPEndpointPolicy.refusal(
                scheme: "https", host: "api.example.com", carriesCredential: true) == nil)
        #expect(
            HTTPEndpointPolicy.refusal(scheme: "http", host: "localhost", carriesCredential: true)
                == nil)
        #expect(
            HTTPEndpointPolicy.refusal(scheme: "http", host: "127.0.0.1", carriesCredential: true)
                == nil)
        #expect(
            HTTPEndpointPolicy.refusal(scheme: "http", host: "::1", carriesCredential: true) == nil)
        #expect(
            HTTPEndpointPolicy.refusal(
                scheme: "http", host: "api.example.com", carriesCredential: false) == nil)
        #expect(
            HTTPEndpointPolicy.refusal(
                scheme: "http", host: "api.example.com", carriesCredential: true) != nil)
        #expect(
            HTTPEndpointPolicy.refusal(scheme: "ftp", host: "example.com", carriesCredential: false)
                != nil)
        #expect(
            HTTPEndpointPolicy.refusal(scheme: nil, host: "example.com", carriesCredential: false)
                != nil)
    }

    @Test
    func
        `HTTPEndpointPolicy classifies RFC 6890 non-global IP literals (incl. NAT64, site-local, IPv4-compatible)`()
    {
        for literal in [
            "127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "192.168.1.1", "172.16.0.1",
            "::1", "[fe80::1]", "fe80::1%en0", "fec0::1", "fc00::1", "::ffff:127.0.0.1",
            "64:ff9b::a9fe:a9fe", "::127.0.0.1", "2001:db8::1", "[0:0:0:0:0:ffff:169.254.169.254]"
        ] {
            #expect(HTTPEndpointPolicy.isInwardAddress(literal), "\(literal)")
        }
        for pub in [
            "8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808", "localhost",
            "api.example.com", ""
        ] {
            #expect(!HTTPEndpointPolicy.isInwardAddress(pub), "\(pub)")
        }
    }
}
