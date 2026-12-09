//
//  SystemProxySettings.swift
//  HTTPClient
//
//  Proxy settings as CFNetwork reads them (ADR 0013): the system's, or a dictionary a test supplies.
//

#if canImport(CFNetwork)

    internal import CFNetwork
    internal import Foundation

    // SAFETY: `dictionary` is an immutable CFDictionary, read-only after creation and safe to share.
    /// Proxy settings as CFNetwork reads them: the system's, or a dictionary a test supplies.
    struct SystemProxySettings: @unchecked Sendable {
        let dictionary: CFDictionary

        /// The current system settings, or `nil` when there are none.
        static func current() -> Self? {
            unsafe CFNetworkCopySystemProxySettings()
                .map { unsafe Self(dictionary: $0.takeRetainedValue()) }
        }
    }

#endif
