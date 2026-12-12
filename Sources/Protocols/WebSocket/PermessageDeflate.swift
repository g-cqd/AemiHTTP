//
//  PermessageDeflate.swift
//  WebSocket
//
//  RFC 7692 — per-connection permessage-deflate over the in-house HTTPDeflate codec.
//  • Context-takeover directions allocate their `Deflator`/`Inflator` **lazily** on first use, so
//    idle or unidirectional connections retain 0 B for unused directions.
//  • `no_context_takeover` directions borrow a codec from a tiny bounded process-wide pool, reset it,
//    run one message, and return it — dropping per-connection memory from ~430 KiB to **0 B**
//    even across thousands of concurrent WebSockets (CWE-770).
//

internal import HTTPDeflate
internal import Synchronization

/// A per-connection RFC 7692 permessage-deflate codec over HTTPDeflate (raw DEFLATE + sync flush).
final class PermessageDeflate {
    /// Bounded process-wide codec pool used exclusively by `no_context_takeover` directions
    /// (RFC 7692 §7.1.1), where zero history carries across messages.
    private enum Pool {
        private static let maxPooled = 8
        private static let deflators = Mutex<[Deflator]>([])
        private static let inflators = Mutex<[Inflator]>([])

        private static func borrow<Codec: Sendable, R>(
            from storage: borrowing Mutex<[Codec]>,
            make: () -> Codec,
            reset: (inout Codec) -> Void,
            _ body: (inout Codec) -> R
        ) -> R {
            var codec = storage.withLock { pool in
                pool.isEmpty ? make() : pool.removeLast()
            }
            reset(&codec)
            let result = body(&codec)
            storage.withLock { pool in
                if pool.count < maxPooled { pool.append(codec) }
            }
            return result
        }

        static func withDeflator<R>(_ body: (inout Deflator) -> R) -> R {
            borrow(from: deflators, make: { Deflator() }, reset: { $0.reset() }, body)
        }

        static func withInflator<R>(_ body: (inout Inflator) -> R) -> R {
            borrow(from: inflators, make: { Inflator() }, reset: { $0.reset() }, body)
        }
    }

    /// The empty-uncompressed DEFLATE block a sync flush ends with — stripped on compress (§7.2.1)
    /// and re-appended on decompress (§7.2.2).
    static let syncTail: [UInt8] = [0x00, 0x00, 0xFF, 0xFF]

    private var compressor: Deflator?
    private var decompressor: Inflator?
    private let serverNoContextTakeover: Bool
    private let clientNoContextTakeover: Bool

    /// Creates a codec for the negotiated `parameters` without eagerly allocating ~430 KiB of LZ77 tables.
    init?(parameters: PermessageDeflateParameters) {
        serverNoContextTakeover = parameters.serverNoContextTakeover
        clientNoContextTakeover = parameters.clientNoContextTakeover
    }

    deinit {
        // The codec state is plain Swift storage; ARC releases any lazily-allocated windows here.
    }

    /// Compresses one outbound message to bit-exact RFC 7692 §7.2.1 framing.
    func compress(_ message: [UInt8]) -> [UInt8]? {
        if serverNoContextTakeover {
            return Pool.withDeflator { Self.runCompress(&$0, message) }
        }
        var active = compressor ?? Deflator()
        let result = Self.runCompress(&active, message)
        compressor = active
        return result
    }

    /// Decompresses one inbound message per RFC 7692 §7.2.2, bounding the output to `maxSize`.
    func decompress(_ message: [UInt8], maxSize: Int) -> [UInt8]? {
        guard maxSize > 0 else {
            return nil
        }
        if clientNoContextTakeover {
            return Pool.withInflator { Self.runDecompress(&$0, message, maxSize: maxSize) }
        }
        var active = decompressor ?? Inflator()
        let result = Self.runDecompress(&active, message, maxSize: maxSize)
        decompressor = active
        return result
    }

    private static func runCompress(_ deflator: inout Deflator, _ message: [UInt8]) -> [UInt8]? {
        var output: [UInt8] = []
        let progress = deflator.pump(message, appendingTo: &output, flush: .sync)
        guard progress == .needsInput, output.count >= syncTail.count else {
            return nil
        }
        return Array(output.dropLast(syncTail.count))
    }

    private static func runDecompress(
        _ inflator: inout Inflator, _ message: [UInt8], maxSize: Int
    ) -> [UInt8]? {
        var output: [UInt8] = []
        do {
            let progress = try inflator.pump(
                message + syncTail, appendingTo: &output, limit: maxSize
            )
            guard progress != .needsOutput else {
                return nil  // the bomb cap fired — fail closed
            }
        }
        catch {
            return nil  // malformed DEFLATE — the connection layer fails the message
        }
        return output
    }
}
