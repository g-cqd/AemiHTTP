//
//  QUICFuzzTests.swift
//  HTTPQUICTests
//
//  Seeded fuzzing of what an unauthenticated peer controls in QUIC: a datagram's headers and,
//  under Initial keys anyone can derive (RFC 9001 §5.2), its frames; the new-Initial parse a server
//  runs before keeping any state; and the transport parameters. Each decoder may return or throw a
//  typed error, never trap. Reaching the end of a run is the assertion; fixed seeds keep failures
//  reproducible (`ADTESTKIT_FUZZ_TRACE=1` prints each iteration's mutations first).
//

import HTTPTestSupport
import Testing

@testable import HTTPQUIC

@Suite("Fuzzing — QUIC decoders never trap", .tags(.fuzz))
struct QUICFuzzTests {
    private let iterations = 4_000

    static let dcid = Array(repeating: UInt8(0x11), count: 8)
    static let scid = Array(repeating: UInt8(0x22), count: 8)

    /// One of every frame type, so mutation reaches each decoder branch (RFC 9000 §19).
    static func everyFrame() -> [QUICFrame] {
        [
            .padding(count: 3),
            .ping,
            .ack(
                largest: 90, delay: 7, firstRange: 2, extraRanges: [QUICACKRange(gap: 1, length: 3)]
            ),
            .resetStream(streamID: 4, errorCode: 0x10C, finalSize: 1_000),
            .stopSending(streamID: 8, errorCode: 0x10C),
            .crypto(offset: 64, data: Array(repeating: 0x16, count: 24)),
            .newToken(Array(repeating: 0x7A, count: 16)),
            .stream(id: 0, offset: 1_200, fin: true, data: Array("fuzz".utf8)),
            .maxData(1 << 20),
            .maxStreamData(streamID: 0, maximum: 1 << 18),
            .maxStreams(bidirectional: true, maximum: 100),
            .dataBlocked(1 << 20),
            .streamDataBlocked(streamID: 0, limit: 4_096),
            .streamsBlocked(bidirectional: false, limit: 3),
            .newConnectionID(
                sequence: 1,
                retirePriorTo: 0,
                id: Array(repeating: 0x33, count: 8),
                resetToken: Array(repeating: 0x44, count: 16)
            ),
            .retireConnectionID(0),
            .pathChallenge(Array(repeating: 0x55, count: 8)),
            .pathResponse(Array(repeating: 0x66, count: 8)),
            .connectionClose(
                isApplication: false,
                errorCode: 0x0A,
                frameType: 0x08,
                reason: "fuzz"
            ),
            .handshakeDone
        ]
    }

    private static func encoded(_ frames: [QUICFrame]) -> [UInt8] {
        var bytes: [UInt8] = []
        for frame in frames { frame.encode(into: &bytes) }
        return bytes
    }

    /// A client Initial to ``dcid``, padded to 1,200 bytes, with a token and CRYPTO data of the given
    /// lengths.
    private static func clientInitial(
        tokenLength: Int,
        cryptoLength: Int,
        number: UInt64
    ) throws -> [UInt8] {
        let keys = QUICPacketProtection.initialProtectors(destinationConnectionID: dcid)
        return try QUICPacketCodec.encodeInitial(
            dcid: dcid,
            scid: scid,
            token: Array(repeating: 0x77, count: tokenLength),
            packetNumber: number,
            frames: [.crypto(offset: 0, data: Array(repeating: 0x01, count: cryptoLength)), .ping],
            protector: keys.client
        )
    }

    /// Decodes `datagram` as the server would, holding the client's Initial keys for `dcid`, and as
    /// a 1-RTT receiver: header protection, AEAD and every frame decoder sit behind this call.
    private static func decodeDatagram(_ datagram: [UInt8]) {
        let keys = QUICPacketProtection.initialProtectors(destinationConnectionID: dcid)
        _ = try? QUICPacketCodec.decodeDatagram(
            datagram,
            localCIDLength: dcid.count,
            initialProtector: keys.client,
            handshakeProtector: nil,
            applicationProtector: keys.client,
            largestReceived: [.initial: 5, .application: 5]
        )
    }

    /// Mutates `corpus` for the suite's iterations, handing each result to `exercise`, and checks
    /// the run completed.
    private func fuzz(
        _ seed: String,
        corpus: [UInt8],
        exercise: (_ mutated: [UInt8]) -> Void
    ) {
        let report = fuzzNeverTraps(
            seed: .named(seed),
            iterations: iterations,
            corpus: { corpus },
            exercise: exercise
        )
        #expect(report.iterations == iterations)
    }

    @Test("the frame decoder tolerates mutations of every frame type")
    func frames() {
        fuzz("quic.frames.mutated", corpus: Self.encoded(Self.everyFrame())) {
            _ = try? QUICFrame.decodeAll($0)
        }
    }

    @Test("datagram decoding tolerates mutated Initial packets, unprotected and protected")
    func initialDatagrams() throws {
        let sealed = try Self.clientInitial(tokenLength: 40, cryptoLength: 200, number: 6)
        fuzz("quic.datagram.initial", corpus: sealed, exercise: Self.decodeDatagram)
    }

    @Test("datagram decoding tolerates mutated 1-RTT packets carrying every frame type")
    func shortHeaderDatagrams() throws {
        let keys = QUICPacketProtection.initialProtectors(destinationConnectionID: Self.dcid)
        let sealed = try QUICPacketCodec.encodeShortHeader(
            dcid: Self.dcid,
            packetNumber: 6,
            frames: Self.everyFrame(),
            protector: keys.client
        )
        fuzz("quic.datagram.short", corpus: sealed, exercise: Self.decodeDatagram)
    }

    /// Mutated frames, sealed after mutation, so each mutation reaches the frame decoders.
    ///
    /// Mutating sealed bytes almost always breaks the AEAD tag, so the datagram tests above stop at
    /// authentication; this goes through header protection and decryption, as a peer holding the
    /// keys can.
    @Test("datagram decoding tolerates validly sealed packets with mutated frames")
    func sealedMutatedFrames() {
        let keys = QUICPacketProtection.initialProtectors(destinationConnectionID: Self.dcid)
        var sealed = 0
        fuzz("quic.datagram.sealed-mutated-frames", corpus: Self.encoded(Self.everyFrame())) {
            payload in
            guard
                let datagram = try? QUICPacketCodec.encodeShortHeader(
                    dcid: Self.dcid,
                    packetNumber: 6,
                    encodedFrames: payload,
                    protector: keys.client
                )
            else {
                return
            }
            sealed += 1
            Self.decodeDatagram(datagram)
        }
        #expect(sealed == iterations, "some mutated payloads were never sealed")
    }

    @Test("the server's new-Initial parse tolerates mutated Initials with tokens")
    func newInitials() throws {
        let sealed = try Self.clientInitial(tokenLength: 90, cryptoLength: 100, number: 0)
        let sealer = QUICRetryTokenSealer()
        let address: [UInt8] = [0x10, 0x02, 0x1F, 0x90, 127, 0, 0, 1]
        fuzz("quic.new-initial", corpus: sealed) { datagram in
            guard let initial = QUICPacketCodec.newInitial(in: datagram) else {
                return
            }
            _ = sealer.open(initial.token, from: address)
        }
    }

    @Test("transport parameter decoding tolerates mutated parameters, from either role")
    func transportParameters() {
        var parameters = QUICTransportParameters.permissivePeer(
            sourceConnectionID: Self.scid,
            streamCredit: 1 << 20
        )
        parameters.originalDestinationConnectionID = Self.dcid
        parameters.retrySourceConnectionID = Self.dcid
        parameters.maxIdleTimeoutMs = 30_000
        let encoded = parameters.encode()
        fuzz("quic.transport-parameters", corpus: encoded) { bytes in
            _ = try? QUICTransportParameters.decode(bytes, sentBy: .server)
            _ = try? QUICTransportParameters.decode(bytes, sentBy: .client)
        }
    }

    @Test("datagram decoding tolerates arbitrary random bytes")
    func randomDatagrams() {
        var rng = SeededRNG(seed: .named("quic.datagram.random"))
        for _ in 0 ..< iterations {
            let length = Int.random(in: 0 ... 1_500, using: &rng)
            var datagram = (0 ..< length).map { _ in UInt8.random(in: 0 ... 255, using: &rng) }
            // Half of them start like a QUIC v1 long header, to get past the first checks.
            if Bool.random(using: &rng), datagram.count > 6 {
                datagram.replaceSubrange(0 ..< 6, with: [0xC0, 0, 0, 0, 1, 8])
            }
            Self.decodeDatagram(datagram)
            _ = QUICPacketCodec.newInitial(in: datagram)
        }
    }
}
