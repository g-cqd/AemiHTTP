import HTTPCore
import HTTPQUIC
import HTTPTransport
import Testing

@Suite("Portable QUIC Batch Receive & Coalescing")
struct PortableQUICBatchReceiveTests {
    private static func makeStream(_ id: UInt64) -> PortableQUICStream {
        PortableQUICStream(
            id: QUICStreamID(id),
            direction: .bidirectional,
            send: { _, _, _ in
                // Unused in receive-only test.
            },
            reset: { _, _ in
                // Unused in receive-only test.
            }
        )
    }

    @Test("PortableQUICStream coalesces queued deliveries in order and preserves FIN")
    func streamCoalescesQueuedDeliveries() async throws {
        let stream = Self.makeStream(0)
        stream.deliver([1, 2, 3], fin: false)
        stream.deliver([4, 5], fin: false)
        stream.deliver([6], fin: true)

        let first = try await stream.receive()
        #expect(first?.bytes == [1, 2, 3, 4, 5, 6])
        #expect(first?.fin == true)

        let eof = try await stream.receive()
        #expect(eof == nil)
    }

    @Test("PortableQUICFrameBatch.merge coalesces same-stream deliveries and keeps resets distinct")
    func frameBatchMergeCoalescesSameStream() {
        let s0 = Self.makeStream(0)
        let s4 = Self.makeStream(4)

        var merged = PortableQUICFrameBatch()
        var b1 = PortableQUICFrameBatch()
        b1.deliveries = [PortableQUICDelivery(stream: s0, isNew: true, bytes: [1, 2], fin: false)]
        var b2 = PortableQUICFrameBatch()
        b2.deliveries = [PortableQUICDelivery(stream: s0, isNew: false, bytes: [3, 4], fin: true)]
        var b3 = PortableQUICFrameBatch()
        b3.deliveries = [PortableQUICDelivery(stream: s4, isNew: true, bytes: [9], fin: false)]
        var b4 = PortableQUICFrameBatch()
        b4.deliveries = [PortableQUICDelivery.reset(s4, code: 42)]

        merged.merge(b1)
        merged.merge(b2)
        merged.merge(b3)
        merged.merge(b4)

        #expect(merged.deliveries.count == 3)
        #expect(merged.deliveries[0].stream.id == QUICStreamID(0))
        #expect(merged.deliveries[0].isNew == true)
        #expect(merged.deliveries[0].bytes == [1, 2, 3, 4])
        #expect(merged.deliveries[0].fin == true)
        #expect(merged.deliveries[1].stream.id == QUICStreamID(4))
        #expect(merged.deliveries[1].bytes == [9])
        #expect(merged.deliveries[2].resetCode == 42)
    }

    @Test(
        "decodeShortHeaderDatagram decodes 1-RTT packet and ignores long-header or corrupted bytes")
    func decodeShortHeaderDatagramRoundTrip() throws {
        let dcid: [UInt8] = [1, 2, 3, 4, 5, 6, 7, 8]
        let (sendProt, _) = QUICPacketProtection.initialProtectors(destinationConnectionID: dcid)
        let frames: [QUICFrame] = [.stream(id: 0, offset: 0, fin: true, data: [0x41, 0x42, 0x43])]
        let encoded = try QUICPacketCodec.encodeShortHeader(
            dcid: dcid,
            packetNumber: 7,
            keyPhase: false,
            frames: frames,
            protector: sendProt
        )

        let decoded = try QUICPacketCodec.decodeShortHeaderDatagram(
            encoded,
            localCIDLength: dcid.count,
            applicationProtector: sendProt,
            largestReceived: 0
        )
        #expect(decoded?.packetNumber == 7)
        #expect(decoded?.keyPhase == false)
        #expect(decoded?.frames == frames)

        var tampered = encoded
        tampered[tampered.count - 1] ^= 0xff
        let badAuth = try QUICPacketCodec.decodeShortHeaderDatagram(
            tampered,
            localCIDLength: dcid.count,
            applicationProtector: sendProt,
            largestReceived: 0
        )
        #expect(badAuth == nil)

        var longHeader = encoded
        longHeader[0] |= 0x80
        let ignoredLong = try QUICPacketCodec.decodeShortHeaderDatagram(
            longHeader,
            localCIDLength: dcid.count,
            applicationProtector: sendProt,
            largestReceived: 0
        )
        #expect(ignoredLong == nil)
    }
}
