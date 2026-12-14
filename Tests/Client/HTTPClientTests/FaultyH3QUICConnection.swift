import HTTPCore
import HTTPTransport

final class FaultyH3QUICConnection: QUICConnection, Sendable {
    let peer = TransportAddress(host: "127.0.0.1", port: 443)
    let negotiatedApplicationProtocol: String? = "h3"
    private let inbound: AsyncStream<any QUICStream>
    private let inboundCont: AsyncStream<any QUICStream>.Continuation

    init() {
        (inbound, inboundCont) = AsyncStream<any QUICStream>.makeStream()
    }

    deinit {
        // Test helper connection.
    }

    func inboundStreams() -> AsyncStream<any QUICStream> { inbound }

    func openStream(direction: QUICStreamDirection) async -> any QUICStream {
        FaultyH3QUICStream(
            id: QUICStreamID(direction == .bidirectional ? 0 : 2),
            direction: direction,
            failOnSendAfter: direction == .bidirectional ? 1 : nil
        )
    }

    func close(errorCode _: UInt64) async {
        inboundCont.finish()
    }
}
