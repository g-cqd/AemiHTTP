# ADR 0017 — PKCS#12 identities are imported in memory, never into the keychain

- **Status:** Accepted
- **Context date:** 2026-12-08

## Context

Network.framework TLS needs a `sec_identity_t`, which `NetworkFrameworkTLS` built with `SecPKCS12Import`. On macOS that
call persists what it imports into the login keychain unless told otherwise. The code deleted the certificate
afterwards, but not the private key: every listener start stored the server's private key in the user's keychain
(CWE-312). Each import also made synchronous `securityd` round trips of about two seconds; parallel listener starts
held every cooperative-pool thread for that long, which surfaced as Network.framework QUIC tests timing out.

## Decision

1. **Identities are imported with `kSecImportToMemoryOnly`** (macOS 15 and later, this package's floor): nothing
   reaches the keychain, and no cleanup step is needed.
2. **The certificate purge that followed the import is removed**: there is nothing left to purge.

## Consequences

- `NetworkFrameworkTLSTests.importPersistsNoPrivateKey` fails if an import leaves the private key in the keychain.
- An import takes milliseconds; the Network.framework QUIC suites went from timeouts (five 60-second limits in ten
  repetitions) to ten clean repetitions in 17 seconds.
- Keys imported before this change remain in the keychains where earlier builds ran; this change does not remove
  them.
