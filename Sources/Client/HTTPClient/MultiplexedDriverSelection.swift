/// Filters live multiplexed drivers and picks the first one with stream capacity.
///
/// Uses per-driver atomic capacity flags for lock-free, zero-actor-hop selection.
func selectReadyDriverFast<D: MultiplexedClientDriver>(
    from drivers: [D]
) -> (chosen: D?, live: [D]) {
    var live: [D] = []
    var chosen: D?
    for driver in drivers {
        if driver.canOpenStreamFast {
            live.append(driver)
            if chosen == nil { chosen = driver }
        }
        else if driver.hasActiveStreamsFast {
            live.append(driver)
        }
    }
    return (chosen, live)
}
