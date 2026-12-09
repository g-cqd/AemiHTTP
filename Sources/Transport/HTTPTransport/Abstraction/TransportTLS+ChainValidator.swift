//
//  TransportTLS+ChainValidator.swift
//  HTTPTransport
//
//  The trust-roots seam for mutual TLS (G3): a factory building a ``TransportTLS/verifyPeer`` hook
//  from a fixed set of root-CA certificates — "the presented chain must validate to one of these
//  CAs" (RFC 5280 §6 path validation) — so a downstream expresses the common CA policy in one line
//  instead of hand-rolling chain validation. Implemented by Security (`SecTrust`) on Darwin and
//  `HTTPTLS.TLSX509ChainValidator` (`swift-certificates`) on portable TLS builds.
//

#if canImport(Security) || HTTP_PORTABLE_TLS_SWIFT

    extension TransportTLS {
        /// Builds a ``verifyPeer`` hook that accepts a presented client-certificate chain only when
        /// it validates to one of `roots` (each a DER-encoded CA certificate) — X.509 path
        /// validation per RFC 5280 §6: chain building, signature verification, and validity windows,
        /// with the anchor set pinned to exactly `roots` (the platform trust store is not consulted).
        ///
        /// Fails closed: an empty chain, an empty `roots`, an undecodable certificate, or any
        /// validation failure rejects the handshake.
        public static func chainValidator(roots: [[UInt8]]) -> @Sendable ([[UInt8]]) -> Bool {
            #if canImport(Security)
                SecurityChainValidator.validator(roots: roots)
            #else
                X509ChainValidator.validator(roots: roots)
            #endif
        }
    }

#endif
