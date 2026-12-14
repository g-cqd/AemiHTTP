internal import Contracts

/// Lock-free stream-opening eligibility advertised by a multiplexed driver to ``HTTPConnectionPool``:
/// a closed driver MUST never advertise stream capacity regardless of the sans-I/O engine's counter.
@Proof(.realizes, .smt2("canOpenMultiplexedStream"))
@Proof(.realizes, .tla("HTTP2DriverLifecycle!ClosedNeverSelectable"))
@Spec(ensures: [
    "implies(isClosed, !result)",
    "implies(!engineCanOpen, !result)",
    "implies(!isClosed && engineCanOpen, result)"
])
func canOpenMultiplexedStream(isClosed: Bool, engineCanOpen: Bool) -> Bool {
    !isClosed && engineCanOpen
}

/// Classifies a pooled multiplexed driver during lock-free selection:
/// `2` = selectable for new streams (`canOpen`),
/// `1` = saturated/draining (`!canOpen && hasActive`, keep in pool until active streams finish),
/// `0` = closed and idle (`!canOpen && !hasActive`, must be evicted so the pool dials a fresh driver).
@Proof(.realizes, .smt2("multiplexedDriverDisposition"))
@Proof(.realizes, .tla("HTTP2DriverLifecycle!NoPermanentOriginWedge"))
@Spec(ensures: [
    "result >= 0",
    "result <= 2",
    "implies(canOpen, result == 2)",
    "implies(!canOpen && hasActive, result == 1)",
    "implies(!canOpen && !hasActive, result == 0)"
])
func multiplexedDriverDisposition(canOpen: Bool, hasActive: Bool) -> Int {
    if canOpen {
        return 2
    }
    if hasActive {
        return 1
    }
    return 0
}

/// Filters live multiplexed drivers and picks the first one with stream capacity.
///
/// Uses per-driver atomic capacity flags for lock-free, zero-actor-hop selection.
@Proof(.realizes, .tla("HTTP2DriverLifecycle!NoPermanentOriginWedge"))
func selectReadyDriverFast<D: MultiplexedClientDriver>(
    from drivers: [D]
) -> (chosen: D?, live: [D]) {
    var live: [D] = []
    var chosen: D?
    for driver in drivers {
        let disposition = multiplexedDriverDisposition(
            canOpen: driver.canOpenStreamFast,
            hasActive: driver.hasActiveStreamsFast
        )
        if disposition == 2 {
            live.append(driver)
            if chosen == nil { chosen = driver }
        }
        else if disposition == 1 {
            live.append(driver)
        }
    }
    return (chosen, live)
}
