//
//  HTTPClientTLSSettings.swift
//  HTTPClient
//
//  The TLS part of an HTTPClientConfiguration, as one connection dial needs it.
//

internal import HTTPTLS

/// What a dial needs to know about TLS: the stack, the pinned anchors, the version floor, and
/// where the portable stack keeps its session tickets.
struct HTTPClientTLSSettings: Sendable {
    let stack: HTTPClientTLSStack
    let anchors: TLSTrustAnchors?
    let minimumVersion: HTTPClientTLSVersion
    let postQuantumOnly: Bool
    let sessionCache: TLSClientSessionCache?

    init(_ configuration: HTTPClientConfiguration, sessionCache: TLSClientSessionCache? = nil) {
        stack = configuration.tlsStack
        anchors = configuration.trustAnchors
        minimumVersion = configuration.minimumTLSVersion
        postQuantumOnly = configuration.postQuantumOnly
        self.sessionCache = sessionCache
    }
}
