//
//  TLSStatelessTicketVault.swift
//  HTTPTLS
//
//  The default ``TLSTicketVault``: stateless, self-encrypted tickets (RFC 8446 §4.6.1's opaque
//  label over RFC 5077 §4's recommended construction, modernized to AEAD). A ticket is
//
//      key name (8) ∥ AES-GCM nonce (12) ∥ AES-256-GCM(state; AAD = key name) ∥ tag (16)
//
//  Backed by in-house constant-time `AemiAEAD.AES256GCM` + `RotatingKeyRing`, with automatic
//  zeroization of temporary encoded/decoded PSK plaintext buffers via `AemiKernels.secureZero`.
//

internal import AemiAEAD
internal import AemiKernels
internal import Crypto

/// Stateless self-encrypted session tickets (RFC 8446 §4.6.1) under caller-provided keys.
public struct TLSStatelessTicketVault: TLSTicketVault {
    private struct SealedTicketKey: Sendable {
        let name: [UInt8]
        let aeadKey: AES256GCM.Key

        init?(_ ticketKey: TLSTicketKey) {
            var rawKey = unsafe ticketKey.secret.withUnsafeBytes { unsafe [UInt8]($0) }
            defer { AemiKernels.secureZero(&rawKey) }
            guard let key = try? AES256GCM.makeKey(rawKey: rawKey) else {
                return nil
            }
            self.name = ticketKey.name
            self.aeadKey = key
        }
    }

    /// The state-encoding version octet (bump on layout change; old tickets then decline).
    private static let encodingVersion: UInt8 = 1
    /// The AES-GCM nonce length.
    private static let nonceLength = AES256GCM.nonceByteCount
    /// The AES-GCM tag length.
    private static let tagLength = AES256GCM.tagByteCount

    /// The rotating ticket key ring — sealing uses `active`; opening accepts any key in the ring.
    private let keyRing: RotatingKeyRing<SealedTicketKey>

    /// Creates a vault over the caller's ticket keys; nil when no valid keys are supplied.
    public init?(keys: [TLSTicketKey]) {
        let expanded = keys.compactMap(SealedTicketKey.init)
        guard expanded.count == keys.count, let ring = RotatingKeyRing(keys: expanded) else {
            return nil
        }
        self.keyRing = ring
    }

    /// Seals under the newest key: name ∥ nonce ∥ ciphertext ∥ tag.
    public func sealTicket(_ state: TLSResumptionState) throws -> [UInt8] {
        let key = keyRing.active
        var plaintext = encode(state)
        defer { AemiKernels.secureZero(&plaintext) }

        var nonce = [UInt8](repeating: 0, count: Self.nonceLength)
        var rng = SystemRandomNumberGenerator()
        for i in nonce.indices {
            nonce[i] = UInt8.random(in: 0 ... 255, using: &rng)
        }
        var ciphertext = [UInt8](repeating: 0, count: plaintext.count)
        var tag = [UInt8](repeating: 0, count: Self.tagLength)
        try AES256GCM.sealInto(
            key: key.aeadKey,
            nonce: nonce,
            plaintext: plaintext,
            aad: key.name,
            ciphertext: &ciphertext,
            tag: &tag
        )
        var ticket = key.name
        ticket.reserveCapacity(
            TLSTicketKey.nameLength + Self.nonceLength + ciphertext.count + Self.tagLength
        )
        ticket.append(contentsOf: nonce)
        ticket.append(contentsOf: ciphertext)
        ticket.append(contentsOf: tag)
        return ticket
    }

    /// Opens any live ticket of ours; every failure mode is the same nil.
    public func openTicket(_ ticket: [UInt8], at now: UInt64) -> TLSResumptionState? {
        let minimum = TLSTicketKey.nameLength + Self.nonceLength + Self.tagLength + 1
        guard ticket.count >= minimum else {
            return nil
        }
        let name = [UInt8](ticket[..<TLSTicketKey.nameLength])
        let nonceEnd = TLSTicketKey.nameLength + Self.nonceLength
        let nonce = [UInt8](ticket[TLSTicketKey.nameLength ..< nonceEnd])
        let ciphertext = [UInt8](ticket[nonceEnd ..< ticket.count - Self.tagLength])
        let tag = [UInt8](ticket[(ticket.count - Self.tagLength)...])

        return keyRing.openFirst { candidate in
            guard AemiKernels.constantTimeEqual(candidate.name, name) else {
                return nil
            }
            var plaintext = [UInt8](repeating: 0, count: ciphertext.count)
            defer { AemiKernels.secureZero(&plaintext) }
            do {
                try AES256GCM.openInto(
                    key: candidate.aeadKey,
                    nonce: nonce,
                    ciphertext: ciphertext,
                    aad: name,
                    tag: tag,
                    plaintext: &plaintext
                )
            }
            catch {
                return nil
            }
            guard let state = try? decode(plaintext), state.isLive(at: now) else {
                return nil
            }
            return state
        }
    }

    /// Encodes the state plaintext (version ∥ hash ∥ issuedAt ∥ lifetime ∥ ageAdd ∥ psk ∥
    /// sni ∥ alpn; empty vectors mean absent).
    private func encode(_ state: TLSResumptionState) -> [UInt8] {
        var builder = TLSHandshakeBuilder()
        builder.u8(Self.encodingVersion)
        builder.u8(state.hash == .sha384 ? 1 : 0)
        builder.u32(UInt32(truncatingIfNeeded: state.issuedAt >> 32))
        builder.u32(UInt32(truncatingIfNeeded: state.issuedAt))
        builder.u32(state.lifetimeSeconds)
        builder.u32(state.ageAdd)
        // SAFETY: the PSK must ride inside the ticket plaintext; materialized once and immediately
        // wiped via `AemiKernels.secureZero` before returning.
        var psk = unsafe state.preSharedKey.withUnsafeBytes { unsafe [UInt8]($0) }
        defer { AemiKernels.secureZero(&psk) }
        builder.vector8 { $0.raw(psk) }
        builder.vector16 { sni in
            if let serverName = state.serverName {
                sni.raw(serverName.utf8)
            }
        }
        builder.vector16 { alpn in
            if let alpnProtocol = state.alpnProtocol {
                alpn.raw(alpnProtocol.utf8)
            }
        }
        return builder.bytes
    }

    /// Decodes a state plaintext; throws on any shape defect (folded to nil by the caller).
    private func decode(_ plaintext: [UInt8]) throws(TLSHandshakeError) -> TLSResumptionState {
        var reader = TLSHandshakeReader(plaintext[...])
        guard try reader.byte("version") == Self.encodingVersion else {
            throw .malformed("ticket version")
        }
        let hash: TLSHashFunction = try reader.byte("hash") == 1 ? .sha384 : .sha256
        let issuedHigh = try reader.u32("issuedAt")
        let issuedLow = try reader.u32("issuedAt")
        let lifetime = try reader.u32("lifetime")
        let ageAdd = try reader.u32("ageAdd")
        var psk = Array(try reader.vector8("psk"))
        defer { AemiKernels.secureZero(&psk) }
        guard psk.count == hash.digestByteCount else {
            throw .malformed("ticket psk length")
        }
        let sni = try reader.vector16("sni")
        let alpn = try reader.vector16("alpn")
        try reader.expectEnd(of: "ticket state")
        return TLSResumptionState(
            preSharedKey: SymmetricKey(data: psk),
            hash: hash,
            issuedAt: UInt64(issuedHigh) << 32 | UInt64(issuedLow),
            lifetimeSeconds: lifetime,
            ageAdd: ageAdd,
            serverName: sni.isEmpty ? nil : String(validating: Array(sni), as: Unicode.UTF8.self),
            alpnProtocol: alpn.isEmpty
                ? nil : String(validating: Array(alpn), as: Unicode.UTF8.self)
        )
    }
}
