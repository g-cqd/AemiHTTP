//
//  PortableTLSLoopback.swift
//  HTTPTransportTests
//
//  The shared PortableTLS loopback harness: a server ``PortableTLSConnection`` on the readiness
//  loop paired with a pure-Swift ``HTTPTLS/TLSClientConnection`` client over a blocking POSIX
//  `socketpair(2)` or loopback TCP descriptor (zero vendored BoringSSL).
//
//  Gated `#if HTTP_PORTABLE_TLS_SWIFT` — runs in the portable TLS build (`HTTP_PORTABLE_TLS=1`).
//

#if HTTP_PORTABLE_TLS_SWIFT

    #if canImport(Darwin)
        internal import Darwin
    #elseif canImport(Glibc)
        internal import Glibc
    #endif
    internal import Dispatch
    import HTTPTLS
    import HTTPTLSRSA
    import Synchronization
    import Testing

    @testable import HTTPTransport

    /// The shared PortableTLS loopback harness.
    enum PortableTLSLoopback {
        /// A send window small enough that a multi-record send is certain to park on writability
        /// part-way through a staged chunk, and large enough that the handshake still fits.
        static let narrowSendBuffer: Int32 = 2_048

        /// A receive window deliberately much larger than ``narrowSendBuffer``.
        static let wideReceiveBuffer: Int32 = 256 * 1_024

        /// Connects a blocking TCP socket to `127.0.0.1:port` with a 5-second read/write watchdog.
        static func connectLoopback(port: UInt16) -> Int32 {
            #if canImport(Darwin)
                let sock = Darwin.socket(AF_INET, SOCK_STREAM, 0)
            #else
                let sock = Glibc.socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
            #endif
            guard sock >= 0 else {
                return -1
            }
            var patience = timeval(tv_sec: 5, tv_usec: 0)
            _ = setsockopt(
                sock, SOL_SOCKET, SO_RCVTIMEO, &patience, socklen_t(MemoryLayout<timeval>.size)
            )
            _ = setsockopt(
                sock, SOL_SOCKET, SO_SNDTIMEO, &patience, socklen_t(MemoryLayout<timeval>.size)
            )
            #if canImport(Darwin)
                var noSigPipe: Int32 = 1
                _ = setsockopt(
                    sock,
                    SOL_SOCKET,
                    SO_NOSIGPIPE,
                    &noSigPipe,
                    socklen_t(MemoryLayout<Int32>.size)
                )
            #endif
            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            addr.sin_addr = in_addr(s_addr: UInt32(0x7F00_0001).bigEndian)
            let ok = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    #if canImport(Darwin)
                        Darwin.connect(sock, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                    #else
                        Glibc.connect(sock, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                    #endif
                }
            }
            guard ok == 0 else {
                _ = close(sock)
                return -1
            }
            return sock
        }

        /// Builds a synchronous client `TLSCertificateIdentity` from PEM cert + private key
        /// (supporting both ECDSA/Ed25519 and RSA via `HTTPTLSRSA`).
        static func makeClientIdentity(
            certificatePEM: String,
            privateKeyPEM: String
        ) throws -> any TLSSynchronousIdentityProvider {
            let chain = PEMDocument.parse(certificatePEM)
                .filter { $0.label == "CERTIFICATE" }
                .map(\.der)
            let signer: any TLSIdentitySigner
            do {
                signer = try TLSPrivateKey(pemRepresentation: privateKeyPEM)
            }
            catch TLSIdentityError.rsaKeyRequiresRSASigner {
                signer = try TLSRSAIdentitySigner(privateKeyPEM: privateKeyPEM)
            }
            return try TLSCertificateIdentity(certificateChainDER: chain, signer: signer)
        }

        /// A connected `SOCK_STREAM` pair with each direction's socket buffers set as given.
        static func makeSocketPair(
            sendBuffer: Int32 = narrowSendBuffer,
            receiveBuffer: Int32 = wideReceiveBuffer
        ) -> (server: Int32, client: Int32) {
            var descriptors = [Int32](repeating: 0, count: 2)
            let paired = descriptors.withUnsafeMutableBufferPointer { buffer in
                #if canImport(Darwin)
                    socketpair(AF_UNIX, SOCK_STREAM, 0, buffer.baseAddress)
                #else
                    socketpair(AF_UNIX, Int32(SOCK_STREAM.rawValue), 0, buffer.baseAddress)
                #endif
            }
            #expect(paired == 0)
            let width = socklen_t(MemoryLayout<Int32>.size)
            var small = sendBuffer
            var large = receiveBuffer
            _ = setsockopt(descriptors[0], SOL_SOCKET, SO_SNDBUF, &small, width)
            _ = setsockopt(descriptors[1], SOL_SOCKET, SO_RCVBUF, &small, width)
            _ = setsockopt(descriptors[0], SOL_SOCKET, SO_RCVBUF, &large, width)
            _ = setsockopt(descriptors[1], SOL_SOCKET, SO_SNDBUF, &large, width)
            var patience = timeval(tv_sec: 5, tv_usec: 0)
            _ = setsockopt(
                descriptors[1],
                SOL_SOCKET,
                SO_RCVTIMEO,
                &patience,
                socklen_t(MemoryLayout<timeval>.size)
            )
            #if canImport(Darwin)
                var noSigPipe: Int32 = 1
                _ = setsockopt(
                    descriptors[1], SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, width
                )
            #endif
            POSIXSocket.setNonBlocking(descriptors[0])
            return (descriptors[0], descriptors[1])
        }

        /// A PEM-based dev `TransportTLS` for the server side.
        static func devTLS(commonName: String = "localhost") throws -> TransportTLS {
            let pem = try DevTLSIdentity.selfSignedPEM(commonName: commonName)
            return TransportTLS(
                pem: TransportTLS.PEMIdentity(
                    certificateChainPEM: pem.certificatePEM,
                    privateKeyPEM: pem.privateKeyPEM
                )
            )
        }

        /// A PEM-based dev SNI identity for `commonName`.
        static func devSNIIdentity(
            commonName: String
        ) throws -> TransportTLS.SNIIdentity {
            let pem = try DevTLSIdentity.selfSignedPEM(commonName: commonName)
            return TransportTLS.SNIIdentity(
                pem: TransportTLS.PEMIdentity(
                    certificateChainPEM: pem.certificatePEM,
                    privateKeyPEM: pem.privateKeyPEM
                )
            )
        }

        /// The server context for `tls`.
        static func makeServerContext(
            _ tls: TransportTLS
        ) throws -> PortableTLSServerContext {
            try PortableTLSServerContext(tls)
        }

        /// The server side: a ``PortableTLSConnection`` on the readiness loop.
        static func makeConnection(
            _ context: PortableTLSServerContext,
            descriptor: Int32,
            loop: TLSEventLoop,
            clientAuth: TransportTLS.ClientAuth = .none,
            verifyPeer: (@Sendable ([[UInt8]]) -> Bool)? = nil
        ) throws -> PortableTLSConnection {
            let id = TransportConnectionID(1)
            guard let engine = context.makeEngine(connectionID: id) else {
                throw TransportError.tlsConfigurationFailed("the context minted no engine")
            }
            return PortableTLSConnection(
                id: id,
                peer: TransportAddress(host: "127.0.0.1", port: 0),
                engine: engine,
                descriptor: descriptor,
                eventLoop: loop,
                clientAuth: clientAuth,
                verifyPeer: verifyPeer
            )
        }

        /// Creates a pure-Swift `HTTPTLS` client bound to `descriptor`.
        static func makeClient(
            descriptor: Int32,
            serverName: String? = nil,
            alpn: [String] = ["h2", "http/1.1"],
            clientIdentity: (any TLSSynchronousIdentityProvider)? = nil
        ) -> Client {
            Client(
                descriptor: descriptor,
                serverName: serverName,
                alpn: alpn,
                clientIdentity: clientIdentity
            )
        }

        /// Occurrences of each octet value — the order-independent oracle.
        static func histogram(_ bytes: some Sequence<UInt8>) -> [Int] {
            var counts = [Int](repeating: 0, count: 256)
            for byte in bytes {
                counts[Int(byte)] += 1
            }
            return counts
        }

        /// A payload in which every octet value occurs exactly `repeats` times.
        static func balancedPayload(repeats: Int) -> [UInt8] {
            (0 ..< (repeats * 256)).map(UInt8.init(truncatingIfNeeded:))
        }
    }

#endif
