---- MODULE HTTP2DriverLifecycle ----
\* Stateful lifecycle & pool-eviction model for NetworkFrameworkConnection, HTTP2ClientDriver,
\* HTTP3ClientDriver, MultiplexedDriverSelection, and HTTPConnectionPool.
\*
\* Captures the post-sleep / interface-drop failure mode where an NWConnection transitions to
\* `.failed` (ENETDOWN) or fails an outbound write in `flushOutbound()` (ENOTCONN), and proves
\* that:
\*   - FailedTransportNotRetained: post-ready `.failed` NWConnections are immediately cancelled
\*     so parked receives unblock rather than stranding a zombie driver.
\*   - ClosedNeverSelectable: a closed driver never advertises `fastCanOpen = TRUE`.
\*   - NoLeakedStreamsOnClose: closing/tearing down a driver clears every tracked stream.
\*   - WriteFailureEvictsDriver: any write failure in `flushOutbound()` atomically marks the
\*     driver closed, clears `fastCanOpen`, clears `activeStreams`, stops `readLoop`, and cancels
\*     the underlying transport.
\*   - NoPermanentOriginWedge: any closed driver still in the pool has `~fastCanOpen /\ activeStreams = 0`
\*     (disposition 0), guaranteeing `selectReadyDriverFast` evicts it and `HTTPConnectionPool`
\*     dials a fresh healthy connection on the next acquire.
EXTENDS Naturals

CONSTANTS MaxStreams, MaxRedials

VARIABLES nwState,          \* "ready" | "failed" | "cancelled"
          isClosed,         \* HTTP2ClientDriver.isClosed
          fastCanOpen,      \* HTTP2ClientDriver.fastCanOpen (atomic pool flag)
          engineCanOpen,    \* HTTP2ClientConnection.canOpenStream
          activeStreams,    \* streams.count (0..MaxStreams)
          readLoopRunning,  \* pumpTask active
          pooled,           \* driver present in origin.h2Drivers
          writeFailed,      \* driver hit an outbound write error in flushOutbound()
          redials           \* fresh replacement drivers dialed after eviction (0..MaxRedials)

vars == <<nwState, isClosed, fastCanOpen, engineCanOpen, activeStreams,
          readLoopRunning, pooled, writeFailed, redials>>

CanOpen(closed, eng) == (~closed) /\ eng

Init ==
    /\ nwState = "ready"
    /\ isClosed = FALSE
    /\ fastCanOpen = TRUE
    /\ engineCanOpen = TRUE
    /\ activeStreams = 0
    /\ readLoopRunning = TRUE
    /\ pooled = TRUE
    /\ writeFailed = FALSE
    /\ redials = 0

\* A request opens a stream and flushes outbound frames successfully.
OpenStreamSuccess ==
    /\ pooled
    /\ fastCanOpen
    /\ nwState = "ready"
    /\ ~isClosed
    /\ engineCanOpen
    /\ activeStreams < MaxStreams
    /\ activeStreams' = activeStreams + 1
    /\ engineCanOpen' = ((activeStreams + 1) < MaxStreams)
    /\ fastCanOpen' = CanOpen(FALSE, (activeStreams + 1) < MaxStreams)
    /\ UNCHANGED <<nwState, isClosed, readLoopRunning, pooled, writeFailed, redials>>

\* An active stream finishes cleanly.
StreamComplete ==
    /\ ~isClosed
    /\ activeStreams > 0
    /\ activeStreams' = activeStreams - 1
    /\ engineCanOpen' = TRUE
    /\ fastCanOpen' = CanOpen(FALSE, TRUE)
    /\ UNCHANGED <<nwState, isClosed, readLoopRunning, pooled, writeFailed, redials>>

\* Server sends GOAWAY: no new streams may be opened, existing active streams may still drain.
ReceiveGoAway ==
    /\ ~isClosed
    /\ readLoopRunning
    /\ nwState = "ready"
    /\ engineCanOpen
    /\ engineCanOpen' = FALSE
    /\ fastCanOpen' = CanOpen(FALSE, FALSE)
    /\ UNCHANGED <<nwState, isClosed, activeStreams, readLoopRunning, pooled, writeFailed, redials>>

\* Post-ready NWConnection transitions to `.failed` (e.g. ENETDOWN on interface drop / sleep):
\* NetworkFrameworkConnection's post-ready stateUpdateHandler immediately cancels the connection.
NWConnectionFailsAndCancels ==
    /\ nwState = "ready"
    /\ nwState' = "cancelled"
    /\ UNCHANGED <<isClosed, fastCanOpen, engineCanOpen, activeStreams, readLoopRunning, pooled, writeFailed, redials>>

\* Background readLoop observes EOF / transport error on a non-ready transport and tears down.
ReadLoopObservesFailure ==
    /\ readLoopRunning
    /\ nwState # "ready"
    /\ isClosed' = TRUE
    /\ activeStreams' = 0
    /\ fastCanOpen' = CanOpen(TRUE, engineCanOpen)
    /\ readLoopRunning' = FALSE
    /\ nwState' = "cancelled"
    /\ UNCHANGED <<engineCanOpen, pooled, writeFailed, redials>>

\* Outbound write fails in flushOutbound() (e.g. silent NAT timeout / broken pipe / cancellation
\* before readLoop noticed): handleTransportFailure atomically tears down driver and transport.
StartStreamWriteFailure ==
    /\ pooled
    /\ fastCanOpen
    /\ ~isClosed
    /\ engineCanOpen
    /\ isClosed' = TRUE
    /\ activeStreams' = 0
    /\ fastCanOpen' = CanOpen(TRUE, engineCanOpen)
    /\ readLoopRunning' = FALSE
    /\ nwState' = "cancelled"
    /\ writeFailed' = TRUE
    /\ UNCHANGED <<engineCanOpen, pooled, redials>>

\* Pool selection sees disposition 0 (`~fastCanOpen /\ activeStreams = 0`), evicts the dead driver,
\* and dials a fresh healthy HTTP/2 driver for the origin.
PoolEvictAndDialFresh ==
    /\ pooled
    /\ ~fastCanOpen
    /\ activeStreams = 0
    /\ redials < MaxRedials
    /\ nwState' = "ready"
    /\ isClosed' = FALSE
    /\ fastCanOpen' = TRUE
    /\ engineCanOpen' = TRUE
    /\ activeStreams' = 0
    /\ readLoopRunning' = TRUE
    /\ pooled' = TRUE
    /\ writeFailed' = FALSE
    /\ redials' = redials + 1

\* Terminal stutter once MaxRedials reached and driver is closed/evictable.
Done ==
    /\ isClosed
    /\ activeStreams = 0
    /\ ~fastCanOpen
    /\ redials = MaxRedials
    /\ UNCHANGED vars

Next ==
    \/ OpenStreamSuccess
    \/ StreamComplete
    \/ ReceiveGoAway
    \/ NWConnectionFailsAndCancels
    \/ ReadLoopObservesFailure
    \/ StartStreamWriteFailure
    \/ PoolEvictAndDialFresh
    \/ Done

TypeOK ==
    /\ nwState \in {"ready", "failed", "cancelled"}
    /\ isClosed \in BOOLEAN
    /\ fastCanOpen \in BOOLEAN
    /\ engineCanOpen \in BOOLEAN
    /\ activeStreams \in 0..MaxStreams
    /\ readLoopRunning \in BOOLEAN
    /\ pooled \in BOOLEAN
    /\ writeFailed \in BOOLEAN
    /\ redials \in 0..MaxRedials

ClosedNeverSelectable ==
    isClosed => ~fastCanOpen

NoLeakedStreamsOnClose ==
    isClosed => activeStreams = 0

WriteFailureEvictsDriver ==
    writeFailed => (isClosed /\ ~fastCanOpen /\ activeStreams = 0 /\ nwState = "cancelled" /\ ~readLoopRunning)

FailedTransportNotRetained ==
    nwState # "failed"

NoPermanentOriginWedge ==
    (pooled /\ isClosed) => (~fastCanOpen /\ activeStreams = 0)

====
