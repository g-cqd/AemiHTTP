//
//  TLSClientConnection+Resumption.swift
//  HTTPTLS
//
//  RFC 8446 §2.2 PSK resumption for the client, psk_dhe_ke only (§4.2.9: a fresh (EC)DHE share
//  always joins the PSK, so resumption keeps forward secrecy), and never 0-RTT:
//
//  - a cached ticket is offered once, as the last ClientHello extension, its binder computed over
//    the truncated ClientHello, and after a HelloRetryRequest over the transcript before it too
//    (§4.2.11.2);
//  - a ServerHello that selects it keys the early secret with the PSK and skips the server's
//    Certificate and CertificateVerify (§2.2);
//  - each NewSessionTicket becomes a PSK derived from the resumption master secret (§4.6.1).
//

internal import Crypto

extension TLSClientConnection {
    /// The server the cached tickets are kept under.
    var sessionCacheServer: String? {
        configuration.sessionCacheKey ?? configuration.serverName
    }

    /// Takes a ticket this configuration can resume with, if the cache has one.
    mutating func takeSessionTicket() {
        guard let cache = configuration.sessionCache, let server = sessionCacheServer else {
            return
        }
        let hashes = Set(configuration.cipherSuites.map(\.hash))
        let protocols = configuration.alpnProtocols
        offeredTicket = cache.take(for: server) { ticket in
            hashes.contains(ticket.hash)
                && (ticket.alpnProtocol.map { protocols.contains($0) } ?? true)
        }
    }

    /// The `pre_shared_key` offer for the ticket taken, if any.
    func preSharedKeyOffer() -> (identity: [UInt8], obfuscatedAge: UInt32, binderLength: Int)? {
        guard let ticket = offeredTicket, let cache = configuration.sessionCache else {
            return nil
        }
        return (
            ticket.identity,
            ticket.obfuscatedAge(at: cache.milliseconds),
            ticket.hash.digestByteCount
        )
    }

    /// Replaces the placeholder binder ending `hello` with the real one (§4.2.11.2):
    /// `HMAC(finished_key(binder_key), Transcript-Hash(prior, Truncate(ClientHello)))`.
    func bindPreSharedKey(
        _ hello: inout [UInt8],
        prior: TLSTranscriptHash?
    ) throws(TLSHandshakeError) {
        guard let ticket = offeredTicket else {
            return
        }
        var ladder = TLSKeySchedule(hash: ticket.hash)
        let binderKey: SymmetricKey
        do {
            try ladder.deriveEarlySecret(preSharedKey: ticket.preSharedKey)
            binderKey = try ladder.binderKey(external: false)  // resumption PSK (§7.1)
        }
        catch {
            throw .internalError("binder key schedule")
        }
        let length = ticket.hash.digestByteCount
        var truncated = prior ?? TLSTranscriptHash(ticket.hash)
        truncated.append(
            Array(hello[..<TLSClientCodec.truncatedLength(ofHello: hello, binderLength: length)])
        )
        let binder = ladder.finishedVerifyData(
            trafficSecret: binderKey,
            transcriptHash: truncated.currentHash
        )
        hello.replaceSubrange((hello.count - length)..., with: binder)
    }

    /// §4.2.11: checks the server's `selected_identity` and returns the PSK it resumes with, or
    /// `nil` when the server chose a full handshake.
    mutating func acceptedPreSharedKey(
        _ hello: TLSClientCodec.ParsedServerHello
    ) throws(TLSHandshakeError) -> SymmetricKey? {
        guard let selected = hello.selectedIdentity else {
            offeredTicket = nil
            return nil
        }
        // "Clients MUST verify that the server's selected_identity is within the range supplied
        // by the client, that the server selected a cipher suite indicating a Hash associated
        // with the PSK" (§4.2.11).
        guard let ticket = offeredTicket, selected == 0, ticket.hash == hello.cipherSuite.hash
        else {
            throw .illegalParameter("ServerHello selected a PSK that was not offered")
        }
        resumed = true
        return ticket.preSharedKey
    }

    /// Drops the offered ticket when the HelloRetryRequest's suite cannot use it (§4.1.2).
    mutating func dropTicketIfIncompatible(with suite: TLSCipherSuite) {
        if let ticket = offeredTicket, ticket.hash != suite.hash {
            offeredTicket = nil
        }
    }

    /// §4.6.1: derives the ticket's PSK and keeps it for a later connection.
    mutating func processNewSessionTicket(
        _ message: TLSHandshakeCoalescer.Message
    ) throws(TLSHandshakeError) {
        var reader = TLSHandshakeReader(message.body)
        let lifetime = try reader.u32("NewSessionTicket.ticket_lifetime")
        let ageAdd = try reader.u32("NewSessionTicket.ticket_age_add")
        let nonce = [UInt8](try reader.vector8("NewSessionTicket.ticket_nonce"))
        let identity = [UInt8](try reader.vector16("NewSessionTicket.ticket"))
        _ = try reader.vector16("NewSessionTicket.extensions")
        try reader.expectEnd(of: "NewSessionTicket")
        guard !identity.isEmpty else {
            throw .malformed("empty NewSessionTicket.ticket")  // §4.6.1: ticket<1..2^16-1>
        }
        guard lifetime > 0, let cache = configuration.sessionCache, let server = sessionCacheServer,
            let master = resumptionMasterSecret, let suite = selectedSuite, let ladder = schedule
        else {
            return  // §4.6.1: a zero lifetime means "do not cache"; no cache, nothing to keep
        }
        cache.store(
            TLSClientSessionTicket(
                identity: identity,
                preSharedKey: ladder.resumptionPreSharedKey(
                    resumptionMasterSecret: master,
                    ticketNonce: nonce
                ),
                hash: suite.hash,
                receivedAtMilliseconds: cache.milliseconds,
                lifetimeSeconds: min(lifetime, TLSNewSessionTicketEncoder.maximumLifetimeSeconds),
                ageAdd: ageAdd,
                alpnProtocol: selectedAlpn
            ),
            for: server
        )
    }
}
