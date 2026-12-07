import HTTPQUIC
import Testing

@Suite("QUIC anti-amplification limit before address validation (RFC 9000 §8.1)")
struct QUICAmplificationLimitTests {
    private static func datagram(_ size: Int) -> [UInt8] { Array(repeating: 0xAB, count: size) }

    @Test("Nothing may be sent before anything was received")
    func nothingBeforeReceiving() {
        var limit = QUICAmplificationLimit()
        let ready = limit.send(Self.datagram(100))
        #expect(ready.isEmpty)
        #expect(limit.queuedCount == 1)
    }

    @Test("At most three times the received bytes leave; the rest waits in order")
    func threeTimesReceived() {
        var limit = QUICAmplificationLimit()
        limit.received(1_200)
        let first = limit.send(Self.datagram(1_500))
        let second = limit.send(Self.datagram(1_500))
        let third = limit.send(Self.datagram(1_500))
        #expect(first.count == 1)
        #expect(second.count == 1)
        #expect(third.isEmpty)
        #expect(limit.sentBytes == 3_000)
        limit.received(100)
        // 3 x 1,300 = 3,900 allows the queued 1,500 only once 4,500 is allowed.
        #expect(limit.release().isEmpty)
        limit.received(200)
        #expect(limit.release().map(\.count) == [1_500])
    }

    @Test("A later datagram never overtakes one already waiting")
    func orderIsKept() {
        var limit = QUICAmplificationLimit()
        limit.received(1_000)
        #expect(limit.send(Self.datagram(2_900)).count == 1)
        #expect(limit.send(Self.datagram(500)).isEmpty)
        // 10 bytes would fit the remaining 100, but must not pass the 500 waiting ahead of it.
        #expect(limit.send(Self.datagram(10)).isEmpty)
        limit.received(200)
        #expect(limit.release().map(\.count) == [500, 10])
    }

    @Test("Once the address is validated, everything waiting leaves and the limit is gone")
    func validationLifts() {
        var limit = QUICAmplificationLimit()
        _ = limit.send(Self.datagram(5_000))
        _ = limit.send(Self.datagram(5_000))
        #expect(limit.validate().map(\.count) == [5_000, 5_000])
        #expect(limit.send(Self.datagram(9_000)).count == 1)
    }

    @Test("What waits is bounded; beyond the bound the newest datagram is dropped")
    func queueIsBounded() {
        var limit = QUICAmplificationLimit()
        for _ in 0 ..< QUICAmplificationLimit.maximumQueued + 5 {
            _ = limit.send(Self.datagram(10))
        }
        #expect(limit.queuedCount == QUICAmplificationLimit.maximumQueued)
    }
}
