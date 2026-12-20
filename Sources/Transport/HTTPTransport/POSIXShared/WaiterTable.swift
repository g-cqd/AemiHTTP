//
//  WaiterTable.swift
//  HTTPTransport
//
//  Flat fd-indexed readiness waiter table shared by ``KqueueEventLoop`` and ``EpollEventLoop``.
//
//  Replaces `[Int32: [Waiter]]` hash tables and `Set<Int32>` registration sets with a bounds-checked
//  `ContiguousArray<Entry>` indexed directly by `fd` (with an inline single-waiter fast path and
//  overflow array for rare concurrent waiters on the same descriptor/direction). Eliminates per-park
//  dictionary hashing and per-event `[Waiter]` heap allocation while preserving 100% Swift 6 strict
//  concurrency and `StrictMemorySafety`.
//

/// Flat fd-indexed waiter table with a sparse fallback for negative or very high descriptors.
struct WaiterTable: Sendable {
    private struct DirectionSlot: Sendable {
        var primary: ReadinessWaiter?
        var overflow: [ReadinessWaiter] = []

        var isEmpty: Bool {
            primary == nil && overflow.isEmpty
        }

        mutating func append(_ waiter: ReadinessWaiter) {
            if primary == nil {
                primary = waiter
            }
            else {
                overflow.append(waiter)
            }
        }

        mutating func remove(id: UInt64) -> Bool {
            if let current = primary, current.id == id {
                if overflow.isEmpty {
                    primary = nil
                }
                else {
                    primary = overflow.removeFirst()
                }
                return true
            }
            if !overflow.isEmpty {
                let before = overflow.count
                overflow.removeAll { $0.id == id }
                return overflow.count < before
            }
            return false
        }

        mutating func drain(into destination: inout [ReadinessWaiter]) {
            if let current = primary {
                destination.append(current)
                primary = nil
            }
            if !overflow.isEmpty {
                destination.append(contentsOf: overflow)
                overflow.removeAll(keepingCapacity: false)
            }
        }
    }

    private struct Entry: Sendable {
        var read = DirectionSlot()
        var write = DirectionSlot()
        /// Whether this descriptor is currently installed in `epoll` (`EPOLL_CTL_MOD` vs `_ADD`).
        var registered = false

        var isEmpty: Bool {
            read.isEmpty && write.isEmpty && !registered
        }

        subscript(direction: WaiterDirection) -> DirectionSlot {
            get {
                switch direction {
                    case .read:
                        read
                    case .write:
                        write
                }
            }
            _modify {
                switch direction {
                    case .read:
                        yield &read
                    case .write:
                        yield &write
                }
            }
        }
    }

    private static let denseLimit = 262_144

    private var dense: ContiguousArray<Entry> = []
    private var sparse: [Int32: Entry] = [:]
    private var nextWaiterID: UInt64 = 0

    /// Parks `handler` on `fd` in `direction`, returning its unique removal id.
    mutating func park(
        _ handler: @escaping @Sendable () -> Void,
        fd: Int32,
        direction: WaiterDirection
    ) -> UInt64 {
        nextWaiterID &+= 1
        let id = nextWaiterID
        let waiter = ReadinessWaiter(id: id, handler: handler)
        mutateOrInsert(fd: fd) { entry in
            entry[direction].append(waiter)
        }
        return id
    }

    /// Removes the waiter `id` parked on `fd` in `direction`; returns whether it was found.
    @discardableResult
    mutating func unpark(id: UInt64, fd: Int32, direction: WaiterDirection) -> Bool {
        mutateExisting(fd: fd) { entry in
            entry[direction].remove(id: id)
        } ?? false
    }

    /// Appends and clears all waiters parked on `fd` in `direction` into `destination`.
    mutating func drain(
        fd: Int32,
        direction: WaiterDirection,
        into destination: inout [ReadinessWaiter]
    ) {
        mutateExisting(fd: fd) { entry in
            entry[direction].drain(into: &destination)
        }
    }

    /// Appends and clears both read and write waiters parked on `fd` (and clears `registered`).
    mutating func drainAll(fd: Int32, into destination: inout [ReadinessWaiter]) {
        mutateExisting(fd: fd) { entry in
            entry.registered = false
            entry.read.drain(into: &destination)
            entry.write.drain(into: &destination)
        }
    }

    /// Whether `fd` has any parked waiter in `direction`.
    func hasWaiters(fd: Int32, direction: WaiterDirection) -> Bool {
        if fd >= 0, Int(fd) < Self.denseLimit {
            let index = Int(fd)
            guard index < dense.count else {
                return false
            }
            return !dense[index][direction].isEmpty
        }
        guard let entry = sparse[fd] else {
            return false
        }
        return !entry[direction].isEmpty
    }

    /// Marks `fd` as registered in `epoll` and returns whether it was already registered.
    mutating func markRegistered(fd: Int32) -> Bool {
        mutateOrInsert(fd: fd) { entry in
            let was = entry.registered
            entry.registered = true
            return was
        }
    }

    /// Clears the `epoll` registered flag for `fd`.
    mutating func clearRegistered(fd: Int32) {
        mutateExisting(fd: fd) { entry in
            entry.registered = false
        }
    }

    @inline(__always)
    private mutating func mutateOrInsert<R>(fd: Int32, _ body: (inout Entry) -> R) -> R {
        if fd >= 0, Int(fd) < Self.denseLimit {
            let index = Int(fd)
            ensureDenseCapacity(for: index)
            return body(&dense[index])
        }
        var entry = sparse[fd, default: Entry()]
        let result = body(&entry)
        sparse[fd] = entry
        return result
    }

    @inline(__always)
    @discardableResult
    private mutating func mutateExisting<R>(fd: Int32, _ body: (inout Entry) -> R) -> R? {
        if fd >= 0, Int(fd) < Self.denseLimit {
            let index = Int(fd)
            guard index < dense.count else {
                return nil
            }
            return body(&dense[index])
        }
        guard var entry = sparse[fd] else {
            return nil
        }
        let result = body(&entry)
        if entry.isEmpty {
            sparse.removeValue(forKey: fd)
        }
        else {
            sparse[fd] = entry
        }
        return result
    }

    private mutating func ensureDenseCapacity(for index: Int) {
        guard index >= dense.count else {
            return
        }
        var target = max(256, dense.count)
        while target <= index {
            target = min(target * 2, Self.denseLimit)
        }
        dense.reserveCapacity(target)
        dense.append(contentsOf: repeatElement(Entry(), count: target - dense.count))
    }
}
