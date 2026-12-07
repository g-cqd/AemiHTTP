//
//  HTTPClientTLSSettings.swift
//  HTTPClient
//
//  The TLS part of an HTTPClientConfiguration, as one connection dial needs it.
//

internal import HTTPTLS

/// What a dial needs to know about TLS: the stack, the pinned anchors, the version floor.
struct HTTPClientTLSSettings: Sendable {
    let stack: HTTPClientTLSStack
    let anchors: TLSTrustAnchors?
    let minimumVersion: HTTPClientTLSVersion

    init(_ configuration: HTTPClientConfiguration) {
        stack = configuration.tlsStack
        anchors = configuration.trustAnchors
        minimumVersion = configuration.minimumTLSVersion
    }
}
