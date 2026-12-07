import HTTPTLS

//
//  PortableQUICServerTestSupport.swift
//  HTTPQUICTests
//
//  What the portable server tests share to drive a connection without a TLS handshake.
//

/// An identity selector for tests that never reach TLS: consulting it is a test bug.
struct NoHandshake: TLSIdentitySelector {
    // swiftlint:disable:next unavailable_function
    func identity(forServerName _: String?) -> any TLSIdentityProvider {
        preconditionFailure("these tests never run a TLS handshake")
    }
}
