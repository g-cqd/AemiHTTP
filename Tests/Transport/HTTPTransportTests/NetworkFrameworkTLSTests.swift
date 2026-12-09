//
//  NetworkFrameworkTLSTests.swift
//  HTTPTransportTests
//
//  TLS + ALPN coverage for the Network.framework backbone: a dev PKCS#12 identity round-trips through
//  SecPKCS12Import, and a real loopback handshake negotiates ALPN "h2" (RFC 7301) — the value the
//  server uses to commit a connection to HTTP/2 (RFC 9113 §3.3).
//

internal import Dispatch
import HTTPTestSupport
internal import Network
internal import Security
import Testing

@testable import HTTPTransport

@Suite("Network.framework backbone — TLS + ALPN", .realNetwork)
struct NetworkFrameworkTLSTests {
    @Test("a dev self-signed identity imports through SecPKCS12Import (PKCS#12 round-trip)")
    func devIdentityImports() throws {
        let tls = try SharedDevTLSIdentity.value()
        #expect(!tls.pkcs12.isEmpty)
        #expect(tls.applicationProtocols.contains("h2"))
        // The blob must import into a sec_identity — the exact path the server takes on bind.
        _ = try NetworkFrameworkTLS.identity(pkcs12: tls.pkcs12, passphrase: tls.passphrase)
    }

    /// CWE-312: an import must not persist the server's private key.
    ///
    /// `SecPKCS12Import` without `kSecImportToMemoryOnly` writes the identity into the login
    /// keychain. The certificate was deleted afterwards, but the private key stayed: every listener
    /// start persisted a server private key the process never asked to store, and each import cost
    /// synchronous `securityd` round trips that stalled parallel listener starts.
    @Test("importing an identity leaves no private key in the keychain")
    func importPersistsNoPrivateKey() throws {
        let tls = try SharedDevTLSIdentity.value()
        let identity = try NetworkFrameworkTLS.identity(
            pkcs12: tls.pkcs12,
            passphrase: tls.passphrase
        )
        let secIdentity = try #require(sec_identity_copy_ref(identity)?.takeRetainedValue())
        var key: SecKey?
        try #require(unsafe SecIdentityCopyPrivateKey(secIdentity, &key) == errSecSuccess)
        let attributes = try #require(key.flatMap { SecKeyCopyAttributes($0) } as? [String: Any])
        let label = try #require(
            attributes[kSecAttrApplicationLabel as String].map { $0 as CFTypeRef })
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationLabel as String: label,
            kSecMatchLimit as String: kSecMatchLimitAll
        ]
        var found: CFTypeRef?
        let status = unsafe SecItemCopyMatching(query as CFDictionary, &found)
        // Whatever an old build left, this test leaves nothing behind.
        _ = SecItemDelete(
            [kSecClass as String: kSecClassKey, kSecAttrApplicationLabel as String: label]
                as CFDictionary
        )
        #expect(status == errSecItemNotFound, "the import persisted the private key (\(status))")
    }

    @Test("a PEM identity is rejected at start() with the documented Security limitation (G3)")
    func pemIdentityIsRejectedWithGuidance() async throws {
        // Security offers no public in-memory certificate + key → SecIdentity constructor, so the
        // Network backbone must fail closed at start() — with guidance — rather than mis-load an
        // empty PKCS#12 (the portable backbone consumes PEM natively).
        let pem = try DevTLSIdentity.selfSignedPEM()
        let tls = TransportTLS(
            pem: TransportTLS.PEMIdentity(
                certificateChainPEM: pem.certificatePEM, privateKeyPEM: pem.privateKeyPEM
            )
        )
        let transport = NetworkFrameworkTransport(
            configuration: TransportConfiguration(port: 0, backbone: .networkFramework, tls: tls)
        )
        await #expect(throws: TransportError.self) {
            _ = try await transport.start()
        }
    }

    @Test("concurrent PKCS#12 imports all succeed — SecPKCS12Import is serialized, not raced")
    func concurrentImportsAreSerialized() async throws {
        let tls = try SharedDevTLSIdentity.value()
        // SecPKCS12Import is not thread-safe; the backbone serializes it. Fan many imports out at
        // once: every one must succeed. Without the lock this races intermittently with an
        // internal/MAC error (the flake this guards against) — here it is deterministic.
        let count = 32
        let succeeded = await withTaskGroup(of: Bool.self) { group in
            for _ in 0 ..< count {
                group.addTask {
                    let identity = try? NetworkFrameworkTLS.identity(
                        pkcs12: tls.pkcs12,
                        passphrase: tls.passphrase
                    )
                    return identity != nil
                }
            }
            return await group.reduce(into: 0) { $0 += $1 ? 1 : 0 }
        }
        #expect(succeeded == count)
    }

    @Test(
        "negotiates ALPN h2 over TLS and reports it on the accepted connection",
        .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
    func negotiatesHTTP2OverTLS() async throws {
        let tls = try SharedDevTLSIdentity.value()
        let transport = NetworkFrameworkTransport(
            configuration: TransportConfiguration(port: 0, backbone: .networkFramework, tls: tls)
        )
        let connections = try await transport.start()
        let port = try #require(NWEndpoint.Port(rawValue: transport.boundPort))

        // Server: the accepted connection is surfaced only after `.ready`, so its ALPN is settled.
        let accepted = Task { () -> String? in
            var iterator = connections.makeAsyncIterator()
            guard let connection = await iterator.next() else {
                return nil
            }
            defer { Task { await connection.close() } }
            return connection.negotiatedApplicationProtocol
        }

        // Client: offer ALPN "h2" and accept the self-signed dev certificate (test only).
        let client = NWConnection(host: "127.0.0.1", port: port, using: Self.clientParameters())
        client.start(queue: .global())
        defer { client.cancel() }

        #expect(await accepted.value == "h2")
        await transport.shutdown()
    }

    @Test("postQuantumOnly is rejected with TransportError.unsupported on Network.framework")
    func postQuantumOnlyRejected() async throws {
        var tls = try DevTLSIdentity.selfSigned(applicationProtocols: ["h2"])
        tls.postQuantumOnly = true

        // TCP listener
        let tcp = NetworkFrameworkTransport(
            configuration: TransportConfiguration(
                host: "127.0.0.1",
                port: 0,
                backbone: .networkFramework,
                tls: tls
            )
        )
        await #expect {
            _ = try await tcp.start()
        } throws: { error in
            if case TransportError.unsupported = error {
                true
            }
            else {
                false
            }
        }

        // QUIC listeners (modern and legacy)
        let quicConfig = TransportConfiguration(
            host: "127.0.0.1",
            port: 0,
            backbone: .networkFramework,
            tls: tls
        )
        var quicTransports: [any QUICServerTransport] = [
            LegacyQUICTransport(configuration: quicConfig)
        ]
        if #available(macOS 26, *) {
            quicTransports.append(ModernQUICTransport(configuration: quicConfig))
        }
        for transport in quicTransports {
            await #expect {
                _ = try await transport.start(admission: nil)
            } throws: { error in
                if case TransportError.unsupported = error {
                    true
                }
                else {
                    false
                }
            }
        }
    }

    /// TLS client parameters advertising ALPN `h2` and trusting any certificate (dev/test only).
    private static func clientParameters() -> NWParameters {
        let options = NWProtocolTLS.Options()
        let security = options.securityProtocolOptions
        "h2".withCString { sec_protocol_options_add_tls_application_protocol(security, $0) }
        sec_protocol_options_set_verify_block(
            security,
            { _, _, complete in complete(true) },
            DispatchQueue.global()
        )
        return NWParameters(tls: options)
    }
}
