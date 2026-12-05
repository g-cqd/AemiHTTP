//
//  BoundedItemStore.swift
//  HTTPDemos
//
//  Bounded, owner-scoped in-memory item repository backed by `Mutex` (strictly capped in both
//  item count and payload size so hostile callers cannot grow memory unbounded — CWE-400).
//

internal import Foundation
internal import Synchronization

/// Thread-safe, strictly bounded item store enforcing per-owner tenant isolation.
public final class BoundedItemStore: Sendable {
    private struct State {
        var nextID: UInt64 = 1
        var items: [String: DemoItem] = [:]
        var order: [String] = []
    }

    private let maxItems: Int
    private let maxTitleLength: Int
    private let state = Mutex<State>(State())

    /// Creates a bounded store capping total stored items at `maxItems` and title length at `maxTitleLength`.
    public init(maxItems: Int = 1_000, maxTitleLength: Int = 120) {
        self.maxItems = max(1, maxItems)
        self.maxTitleLength = max(1, maxTitleLength)
    }

    deinit {
        // State is released automatically with ARC.
    }

    /// Lists items belonging exclusively to `owner` (zero cross-tenant leakage).
    public func list(owner: String) -> [DemoItem] {
        state.withLock { state in
            state.order.compactMap { id in
                guard let item = state.items[id], item.owner == owner else {
                    return nil
                }
                return item
            }
        }
    }

    /// Returns one item by `id` only if it is owned by `owner`.
    public func item(id: String, owner: String) -> DemoItem? {
        state.withLock { state in
            guard let item = state.items[id], item.owner == owner else {
                return nil
            }
            return item
        }
    }

    /// Validates `rawTitle` and stores a new item owned by `owner`.
    public func create(
        rawTitle: String,
        owner: String,
        nowSeconds: Int
    ) throws(DemoStoreError) -> DemoItem {
        let trimmed = rawTitle.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= maxTitleLength,
            !trimmed.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F })
        else {
            throw .invalidTitle
        }
        return try state.withLock { state throws(DemoStoreError) in
            guard state.items.count < maxItems else {
                throw .capacityReached(limit: maxItems)
            }
            let id = "item-\(state.nextID)"
            state.nextID &+= 1
            let item = DemoItem(id: id, owner: owner, title: trimmed, createdAt: nowSeconds)
            state.items[id] = item
            state.order.append(id)
            return item
        }
    }

    /// Deletes `id` only if owned by `owner`.
    public func delete(id: String, owner: String) throws(DemoStoreError) {
        try state.withLock { state throws(DemoStoreError) in
            guard let existing = state.items[id], existing.owner == owner else {
                throw .notFound
            }
            state.items.removeValue(forKey: id)
            if let idx = state.order.firstIndex(of: id) {
                state.order.remove(at: idx)
            }
        }
    }
}
