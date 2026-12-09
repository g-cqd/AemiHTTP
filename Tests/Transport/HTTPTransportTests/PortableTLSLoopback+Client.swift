//
//  PortableTLSLoopback+Client.swift
//  HTTPTransportTests
//
//  Blocking-socket TLS 1.3 test client over `HTTPTLS.TLSClientConnection` for ``PortableTLSLoopback``.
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

    @testable import HTTPTransport

    extension PortableTLSLoopback {
        private struct PermissiveLoopbackChainValidator: TLSClientChainValidator {
            func validate(chainDER _: [[UInt8]]) async -> TLSChainVerdict { .accepted }
        }

        /// Blocking-socket TLS 1.3 test client driven by `HTTPTLS.TLSClientConnection`.
        final class Client: @unchecked Sendable {
            private let descriptor: Int32
            private var connection: TLSClientConnection?
            private var pendingPlaintext: [UInt8] = []
            private var peerClosed = false

            init(
                descriptor: Int32,
                serverName: String? = nil,
                alpn: [String] = ["h2", "http/1.1"],
                clientIdentity: (any TLSSynchronousIdentityProvider)? = nil
            ) {
                self.descriptor = descriptor
                var config = TLSClientConfiguration(serverName: serverName, trustRootsDER: [])
                config.alpnProtocols = alpn
                config.serverChainValidator = PermissiveLoopbackChainValidator()
                config.certificateVerifier = TLSRSACertificateVerifier()
                config.clientIdentity = clientIdentity
                self.connection = try? TLSClientConnection(configuration: config)
            }

            deinit {
                // Caller owns and closes `descriptor`.
            }

            /// Runs the TLS 1.3 client handshake to completion over `descriptor`.
            func connect() -> Bool {
                guard connection != nil else {
                    return false
                }
                do {
                    try connection?.start()
                    guard writeAll(connection?.outboundBytes() ?? []) else {
                        return false
                    }
                    while connection?.state != .connected {
                        guard let chunk = readSocketChunk(), !chunk.isEmpty else {
                            return false
                        }
                        let events = try receiveSync(chunk)
                        guard writeAll(connection?.outboundBytes() ?? []) else {
                            return false
                        }
                        for event in events {
                            switch event {
                                case .applicationData(let data):
                                    pendingPlaintext.append(contentsOf: data)
                                case .peerClosed:
                                    peerClosed = true
                                case .handshakeCompleted:
                                    break
                            }
                        }
                        if peerClosed, connection?.state != .connected {
                            return false
                        }
                    }
                    return true
                }
                catch {
                    _ = writeAll(connection?.outboundBytes() ?? [])
                    return false
                }
            }

            /// Encrypts and writes all bytes of `payload`, returning the byte count written or `-1`.
            @discardableResult
            func write(_ payload: [UInt8]) -> Int {
                do {
                    var offset = 0
                    while offset < payload.count {
                        let end = min(payload.count, offset + 16_384)
                        try connection?.send(applicationData: Array(payload[offset ..< end]))
                        guard writeAll(connection?.outboundBytes() ?? []) else {
                            return -1
                        }
                        offset = end
                    }
                    return payload.count
                }
                catch {
                    return -1
                }
            }

            /// Reads up to `limit` decrypted bytes (at least one read when buffer is empty).
            func read(upTo limit: Int) -> [UInt8] {
                guard limit > 0 else {
                    return []
                }
                while pendingPlaintext.isEmpty, !peerClosed {
                    guard let chunk = readSocketChunk(), !chunk.isEmpty else {
                        peerClosed = true
                        break
                    }
                    do {
                        let events = try receiveSync(chunk)
                        _ = writeAll(connection?.outboundBytes() ?? [])
                        for event in events {
                            switch event {
                                case .applicationData(let data):
                                    pendingPlaintext.append(contentsOf: data)
                                case .peerClosed:
                                    peerClosed = true
                                case .handshakeCompleted:
                                    break
                            }
                        }
                    }
                    catch {
                        _ = writeAll(connection?.outboundBytes() ?? [])
                        peerClosed = true
                        break
                    }
                }
                guard !pendingPlaintext.isEmpty else {
                    return []
                }
                let take = min(limit, pendingPlaintext.count)
                let out = Array(pendingPlaintext[..<take])
                pendingPlaintext.removeFirst(take)
                return out
            }

            /// Drains up to `limit` plaintext bytes until `limit` is reached or EOF/error occurs.
            func drain(upTo limit: Int) -> [UInt8] {
                var collected: [UInt8] = []
                collected.reserveCapacity(limit)
                while collected.count < limit {
                    let piece = read(upTo: limit - collected.count)
                    guard !piece.isEmpty else {
                        break
                    }
                    collected.append(contentsOf: piece)
                }
                return collected
            }

            /// Sends RFC 8446 §6.1 `close_notify` and flushes it to the socket.
            func shutdown() {
                connection?.close()
                _ = writeAll(connection?.outboundBytes() ?? [])
            }

            /// Server leaf certificate Common Name (the SNI / reload oracle).
            func peerSubject() -> String? {
                connection?.peerCertificateChainDER.first.flatMap(X509SubjectCommonName.extract)
            }

            private func receiveSync(_ bytes: [UInt8]) throws -> [TLSClientEvent] {
                guard var conn = connection else {
                    return []
                }
                let done = DispatchSemaphore(value: 0)
                let resultBox = Mutex<Result<[TLSClientEvent], any Error>>(.success([]))
                let outConn = Mutex<TLSClientConnection?>(nil)
                Task.detached {
                    do {
                        let events = try await conn.receive(bytes)
                        outConn.withLock { $0 = conn }
                        resultBox.withLock { $0 = .success(events) }
                    }
                    catch {
                        outConn.withLock { $0 = conn }
                        resultBox.withLock { $0 = .failure(error) }
                    }
                    done.signal()
                }
                done.wait()
                if let updated = outConn.withLock(\.self) {
                    connection = updated
                }
                return try resultBox.withLock(\.self).get()
            }

            private func writeAll(_ bytes: [UInt8]) -> Bool {
                guard !bytes.isEmpty else {
                    return true
                }
                var offset = 0
                while offset < bytes.count {
                    let n = bytes.withUnsafeBytes { raw -> Int in
                        guard let base = raw.baseAddress else {
                            return -1
                        }
                        #if canImport(Darwin)
                            return Darwin.send(
                                descriptor, base.advanced(by: offset), bytes.count - offset, 0
                            )
                        #else
                            return Glibc.send(
                                descriptor,
                                base.advanced(by: offset),
                                bytes.count - offset,
                                Int32(MSG_NOSIGNAL)
                            )
                        #endif
                    }
                    if n > 0 {
                        offset += n
                    }
                    else if errno == EINTR {
                        continue
                    }
                    else {
                        return false
                    }
                }
                return true
            }

            private func readSocketChunk() -> [UInt8]? {
                var buf = [UInt8](repeating: 0, count: 32_768)
                while true {
                    let n = buf.withUnsafeMutableBytes { raw -> Int in
                        guard let base = raw.baseAddress else {
                            return -1
                        }
                        #if canImport(Darwin)
                            return Darwin.read(descriptor, base, raw.count)
                        #else
                            return Glibc.read(descriptor, base, raw.count)
                        #endif
                    }
                    if n > 0 {
                        return Array(buf[..<n])
                    }
                    if n == 0 {
                        return []
                    }
                    if errno == EINTR {
                        continue
                    }
                    return nil
                }
            }
        }
    }

#endif
