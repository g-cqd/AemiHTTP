//
//  CodecDifferentialSupport.swift
//  HTTPTestSupport
//
//  Shared corpus, mutation, and bidirectional comparison helpers for header-compression
//  differential tests (HPACK vs golang.org/x/net/http2/hpack and QPACK vs github.com/quic-go/qpack).
//

internal import Foundation
public import Testing

/// Shared helpers for differential header-codec tests backed by ``QUICGoPeer``.
public enum CodecDifferentialSupport {
    /// Produces `count` deterministically mutated copies of `seedBlock` preceded by `canonicalInvalid`.
    public static func mutatedBlocks(
        seed: String,
        from seedBlock: [UInt8],
        canonicalInvalid: [[UInt8]],
        count: Int = 197
    ) -> [[UInt8]] {
        var rng = SeededRNG(seed: .named(seed))
        var mutated = canonicalInvalid
        mutated.reserveCapacity(canonicalInvalid.count + count)
        for _ in 0 ..< count {
            var copy = seedBlock
            let edits = Int.random(in: 1 ... 3, using: &rng)
            for _ in 0 ..< edits where !copy.isEmpty {
                let pos = Int.random(in: 0 ..< copy.count, using: &rng)
                switch Int.random(in: 0 ..< 3, using: &rng) {
                    case 0:
                        copy[pos] ^= UInt8.random(in: 1 ... 255, using: &rng)
                    case 1:
                        copy.remove(at: pos)
                    default:
                        copy.insert(UInt8.random(in: 0 ... 255, using: &rng), at: pos)
                }
            }
            mutated.append(copy)
        }
        return mutated
    }

    /// Compares our encoder/decoder against the Go oracle in both directions across `lists`.
    public static func verifyBidirectional(
        lists: [[QUICGoPeer.DiffHeader]],
        encodeOp: String,
        decodeOp: String,
        maxSize: UInt32? = nil,
        ourEncode: ([QUICGoPeer.DiffHeader]) -> [UInt8],
        ourDecode: ([UInt8]) throws -> [QUICGoPeer.DiffHeader],
        sourceLocation: SourceLocation = #_sourceLocation
    ) throws {
        // Direction A: our encoder -> Go reference decoder.
        let ourBlocks = lists.map(ourEncode)
        let goDecoded = try QUICGoPeer.differential(
            .init(op: decodeOp, blocks: ourBlocks, maxSize: maxSize)
        )
        #expect(goDecoded.count == lists.count, sourceLocation: sourceLocation)
        for (index, expected) in lists.enumerated() {
            #expect(
                goDecoded[index].error == nil,
                "oracle rejected our block \(index): \(goDecoded[index].error ?? "")",
                sourceLocation: sourceLocation
            )
            #expect(
                goDecoded[index].headers == expected,
                "Direction A mismatch at block \(index)",
                sourceLocation: sourceLocation
            )
        }

        // Direction B: Go reference encoder -> our decoder.
        let goEncoded = try QUICGoPeer.differential(
            .init(op: encodeOp, lists: lists, maxSize: maxSize)
        )
        #expect(goEncoded.count == lists.count, sourceLocation: sourceLocation)
        for (index, expected) in lists.enumerated() {
            let wire = try #require(goEncoded[index].decodedBytes, sourceLocation: sourceLocation)
            let decoded = try ourDecode(wire)
            #expect(
                decoded == expected,
                "Direction B mismatch at block \(index)",
                sourceLocation: sourceLocation
            )
        }
    }

    /// Feeds `blocks` to both decoders; requires the first `canonicalInvalidCount` to fail on both
    /// sides and every mutually-accepted mutated block to produce identical headers.
    public static func verifyMutated(
        blocks: [[UInt8]],
        canonicalInvalidCount: Int,
        decodeOp: String,
        maxSize: UInt32? = nil,
        ourDecode: ([UInt8]) -> [QUICGoPeer.DiffHeader]?,
        sourceLocation: SourceLocation = #_sourceLocation
    ) throws {
        let goResults = try QUICGoPeer.differential(
            .init(op: decodeOp, blocks: blocks, maxSize: maxSize)
        )
        for (index, block) in blocks.enumerated() {
            let ours = ourDecode(block)
            let theirs = goResults[index].headers
            if index < canonicalInvalidCount {
                #expect(
                    ours == nil,
                    "our decoder accepted invalid case \(index)",
                    sourceLocation: sourceLocation
                )
                #expect(
                    theirs == nil,
                    "oracle decoder accepted invalid case \(index)",
                    sourceLocation: sourceLocation
                )
            }
            else if let ours, let theirs {
                #expect(
                    ours == theirs,
                    "decoded fields diverged on mutated block \(index)",
                    sourceLocation: sourceLocation
                )
            }
        }
    }

    /// Builds a deterministic corpus of `count` diverse header lists with static matches, custom
    /// headers, empty values, and UTF-8 values.
    public static func headerCorpus(seed: String, count: Int = 60) -> [[QUICGoPeer.DiffHeader]] {
        var rng = SeededRNG(seed: .named(seed))
        let methods = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"]
        let contentTypes = [
            "text/plain", "application/json", "text/html; charset=utf-8",
            "text/plain;charset=utf-8", "application/octet-stream"
        ]
        let names = [
            "x-request-id", "x-tenant", "x-forwarded-for", "x-empty", "cache-control",
            "accept-encoding", "authorization", "cookie", "strict-transport-security"
        ]
        var lists: [[QUICGoPeer.DiffHeader]] = [
            [
                .init(name: ":method", value: "GET"),
                .init(name: ":scheme", value: "https"),
                .init(name: ":path", value: "/"),
                .init(name: ":authority", value: "www.example.com"),
                .init(name: "content-type", value: "text/html; charset=utf-8"),
                .init(
                    name: "strict-transport-security",
                    value: "max-age=31536000; includesubdomains; preload"
                ),
                .init(name: "x-empty", value: ""),
                .init(name: "x-utf8", value: "café-naïve-🌍")
            ]
        ]
        for index in 0 ..< max(0, count - 1) {
            var list: [QUICGoPeer.DiffHeader] = [
                .init(name: ":method", value: methods[index % methods.count]),
                .init(name: ":scheme", value: index.isMultiple(of: 2) ? "https" : "http"),
                .init(name: ":path", value: "/api/\(index % 11)?v=\(index)"),
                .init(name: ":authority", value: "host-\(index % 7).example.test"),
                .init(name: "content-type", value: contentTypes[index % contentTypes.count])
            ]
            let extra = Int.random(in: 1 ... 6, using: &rng)
            for _ in 0 ..< extra {
                let name = names[Int.random(in: 0 ..< names.count, using: &rng)]
                let valLen = Int.random(in: 0 ... 40, using: &rng)
                let bytes = (0 ..< valLen).map { _ in UInt8.random(in: 0x20 ... 0x7E, using: &rng) }
                list.append(.init(name: name, value: String(bytes: bytes, encoding: .utf8) ?? ""))
            }
            lists.append(list)
        }
        return lists
    }
}
