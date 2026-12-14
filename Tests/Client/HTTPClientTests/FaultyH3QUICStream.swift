import HTTPCore
import HTTPTransport
import Synchronization

final class FaultyH3QUICStream: QUICStream, Sendable {
    let id: QUICStreamID
    let direction: QUICStreamDirection
    let failOnSendAfter: Int?
    private let sends = Mutex(0)
    private let receiveGate =
        Mutex<CheckedContinuation<(bytes: [UInt8], fin: Bool)?, any Error>?>(nil)

    init(id: QUICStreamID, direction: QUICStreamDirection, failOnSendAfter: Int?) {
        self.id = id
        self.direction = direction
        self.failOnSendAfter = failOnSendAfter
    }

    deinit {
        // Test helper stream.
    }

    func receive() async throws -> (bytes: [UInt8], fin: Bool)? {
        guard failOnSendAfter != nil else {
            return nil
        }
        return try await withCheckedThrowingContinuation { cont in
            receiveGate.withLock { $0 = cont }
        }
    }

    func send(_: [UInt8], fin _: Bool) async throws {
        let count = sends.withLock { current -> Int in
            current += 1
            return current
        }
        if let limit = failOnSendAfter, count > limit {
            throw TransportError.ioFailed("QUIC: ENOTCONN")
        }
    }

    func reset(errorCode _: UInt64) {
        let cont = receiveGate.withLock {
            current -> CheckedContinuation<(bytes: [UInt8], fin: Bool)?, any Error>? in
            let existing = current
            current = nil
            return existing
        }
        cont?.resume(returning: nil)
    }
}
