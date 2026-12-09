//
//  X509ChainValidator.swift
//  HTTPTransport
//
//  Portable RFC 5280 §6 path validation for ``TransportTLS/chainValidator(roots:)`` backed by
//  `HTTPTLS.TLSX509ChainValidator` (apple/swift-certificates). Replaces the legacy BoringSSL
//  `X509_STORE` validator with zero vendored C code.
//

#if HTTP_PORTABLE_TLS_SWIFT

    internal import Dispatch
    internal import HTTPTLS
    internal import Synchronization

    /// RFC 5280 §6 chain validator over pinned DER roots via `HTTPTLS.TLSX509ChainValidator`.
    enum X509ChainValidator {
        static func validator(roots: [[UInt8]]) -> @Sendable ([[UInt8]]) -> Bool {
            guard let inner = try? TLSX509ChainValidator(rootsDER: roots) else {
                return { _ in false }
            }
            return { chain in
                guard !chain.isEmpty else {
                    return false
                }
                let done = DispatchSemaphore(value: 0)
                let accepted = Mutex(false)
                Task.detached {
                    let verdict = await inner.validate(chainDER: chain)
                    if case .accepted = verdict {
                        accepted.withLock { $0 = true }
                    }
                    done.signal()
                }
                done.wait()
                return accepted.withLock(\.self)
            }
        }
    }

#endif
