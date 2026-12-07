//
//  TLSClientSessionTicket.swift
//  HTTPTLS
//
//  RFC 8446 §4.6.1 — one ticket as the client keeps it: the opaque identity the server issued,
//  the per-ticket PSK derived from the resumption master secret, the hash that PSK is bound to,
//  and what the §4.2.11.1 obfuscated age and the lifetime check need.
//

internal import Crypto

/// A session ticket the client may offer once (RFC 8446 §4.6.1, §C.4).
struct TLSClientSessionTicket: Sendable {
    /// The opaque ticket, offered as the PSK identity (§4.2.11).
    let identity: [UInt8]
    /// `HKDF-Expand-Label(resumption_master_secret, "resumption", ticket_nonce, Hash.length)`.
    let preSharedKey: SymmetricKey
    /// The hash of the suite the ticket was issued under; the PSK may only be used with it.
    let hash: TLSHashFunction
    /// When the ticket arrived, in the cache clock's milliseconds.
    let receivedAtMilliseconds: UInt64
    /// `ticket_lifetime`, capped at seven days (§4.6.1).
    let lifetimeSeconds: UInt32
    /// `ticket_age_add` (§4.6.1), added to the age to obfuscate it (§4.2.11.1).
    let ageAdd: UInt32
    /// The ALPN protocol the issuing connection negotiated.
    let alpnProtocol: String?

    /// Whether the ticket has outlived its lifetime at `now` (§4.6.1).
    func isExpired(at now: UInt64) -> Bool {
        let lifetime = UInt64(lifetimeSeconds) * 1_000
        return now < receivedAtMilliseconds || now - receivedAtMilliseconds >= lifetime
    }

    /// `obfuscated_ticket_age` at `now` (§4.2.11.1): the age in milliseconds plus `ageAdd`, mod 2^32.
    func obfuscatedAge(at now: UInt64) -> UInt32 {
        UInt32(truncatingIfNeeded: now &- receivedAtMilliseconds) &+ ageAdd
    }
}
