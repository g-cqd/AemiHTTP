//
//  DemoStoreError.swift
//  HTTPDemos
//
//  Typed domain errors thrown by ``BoundedItemStore``.
//

/// Rejection reasons from ``BoundedItemStore``.
public enum DemoStoreError: Error, Sendable, Equatable {
    case invalidTitle
    case capacityReached(limit: Int)
    case notFound
}
