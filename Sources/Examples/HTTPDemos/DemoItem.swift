//
//  DemoItem.swift
//  HTTPDemos
//
//  Persisted item record owned by a verified JWT principal in ``HardenedAPIDemo``.
//

/// One persisted task record returned by ``HardenedAPIDemo``.
public struct DemoItem: Codable, Sendable, Equatable {
    /// Stable monotonic identifier.
    public let id: String
    /// Authenticated principal (`sub` claim) that owns this item.
    public let owner: String
    /// Validated item title (1...120 non-control characters).
    public let title: String
    /// Creation timestamp (epoch seconds from the injected clock).
    public let createdAt: Int

    /// Creates a demo item.
    public init(id: String, owner: String, title: String, createdAt: Int) {
        self.id = id
        self.owner = owner
        self.title = title
        self.createdAt = createdAt
    }
}
