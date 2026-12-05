//
//  CreateDemoItemRequest.swift
//  HTTPDemos
//
//  Untrusted create-item payload validated before entering ``BoundedItemStore``.
//

/// Request payload for creating a ``DemoItem``.
public struct CreateDemoItemRequest: Codable, Sendable, Equatable {
    /// Untrusted title supplied by the client; validated before storage.
    public let title: String

    /// Creates a create-item request payload.
    public init(title: String) {
        self.title = title
    }
}
