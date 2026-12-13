---- MODULE HTTP2FlowControl ----
\* Stateful RFC 9113 §5.1 stream lifecycle + §6.9 consumption-gated receive flow-control model,
\* hand-written from Sources/Protocols/HTTP2/HTTP2Stream.swift, HTTP2Connection.swift,
\* HTTP2Connection+FlowControl.swift, HTTP2Connection+ReceiveWindows.swift,
\* HTTP2Connection+Headers.swift, and HTTP2Connection+Connect.swift.
\*
\* Models multiple concurrent gated streams (streaming routes and RFC 8441 tunnels) sharing one
\* connection receive window (`ConnCap`) and each holding its own stream receive window (`StreamCap`).
\* Proves:
\*   - ConnectionWindowConservation: connWin + connOut + connConsumed = ConnCap
\*   - OutstandingMatchesActiveStreams: connOut equals the exact sum of live streams' unconsumed bytes
\*     (catches stream-error / trailer-error / tunnel-close paths that drop a StreamRecord without
\*      returning its receiveOutstanding credit to the shared connection window)
\*   - BoundedUnconsumedMemory: unconsumed bytes never exceed ConnCap or StreamCap
\*   - AntiStallRelease: whenever more than half the connection window is consumed or remaining drops
\*     below half, credit is released rather than sitting stranded in connConsumed.
EXTENDS Naturals, FiniteSets

CONSTANTS ConnCap, StreamCap

Streams == {"s1", "s2"}

VARIABLES state,         \* per-stream RFC 9113 §5.1 state: "idle","open","halfClosedRemote","halfClosedLocal","closed"
          inTable,       \* whether the StreamRecord is currently present in `streams`
          connWin,       \* connectionReceiveWindow
          connOut,       \* connectionReceiveOutstanding
          connConsumed,  \* connectionReceiveConsumed
          sWin,          \* per-stream receiveWindow
          sOut,          \* per-stream receiveOutstanding
          sConsumed,     \* per-stream receiveConsumed
          sReleased      \* whether releaseReceiveWindow was explicitly called while still inTable

vars == <<state, inTable, connWin, connOut, connConsumed, sWin, sOut, sConsumed, sReleased>>

SumActiveOut ==
    (IF inTable["s1"] THEN sOut["s1"] ELSE 0) + (IF inTable["s2"] THEN sOut["s2"] ELSE 0)

ShouldRelease(accrued, remaining, cap) ==
    /\ accrued > 0
    /\ (accrued * 2 >= cap \/ remaining * 2 < cap)

\* Credit `c` octets to connection receive window (exact model of creditConnectionReceiveWindow).
CreditConn(c) ==
    LET newOut == connOut - c IN
    LET newAcc == connConsumed + c IN
    IF ShouldRelease(newAcc, connWin, ConnCap)
       THEN /\ connOut' = newOut
            /\ connWin' = connWin + newAcc
            /\ connConsumed' = 0
       ELSE /\ connOut' = newOut
            /\ connWin' = connWin
            /\ connConsumed' = newAcc

Init ==
    /\ state = [s \in Streams |-> "idle"]
    /\ inTable = [s \in Streams |-> FALSE]
    /\ connWin = ConnCap
    /\ connOut = 0
    /\ connConsumed = 0
    /\ sWin = [s \in Streams |-> StreamCap]
    /\ sOut = [s \in Streams |-> 0]
    /\ sConsumed = [s \in Streams |-> 0]
    /\ sReleased = [s \in Streams |-> FALSE]

\* Peer opens a stream with HEADERS (endStream = FALSE or TRUE).
OpenStream(s, endStream) ==
    /\ state[s] = "idle"
    /\ state' = [state EXCEPT ![s] = IF endStream THEN "halfClosedRemote" ELSE "open"]
    /\ inTable' = [inTable EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<connWin, connOut, connConsumed, sWin, sOut, sConsumed, sReleased>>

\* Peer sends gated DATA of length `len` (1..StreamCap) within both windows.
\* If debiting drives remaining window below half while accrued credit is owed, flush the accrued
\* WINDOW_UPDATE immediately so `AntiStallThreshold` holds on every reachable state.
RecvData(s, len, endStream) ==
    /\ inTable[s]
    /\ state[s] \in {"open", "halfClosedLocal"}
    /\ len >= 1
    /\ len <= connWin
    /\ len <= sWin[s]
    /\ LET remConn == connWin - len IN
       LET remStream == sWin[s] - len IN
       LET nextState ==
             IF endStream
                THEN IF state[s] = "open" THEN "halfClosedRemote" ELSE "closed"
                ELSE state[s] IN
       /\ connOut' = connOut + len
       /\ IF ShouldRelease(connConsumed, remConn, ConnCap)
             THEN /\ connWin' = remConn + connConsumed
                  /\ connConsumed' = 0
             ELSE /\ connWin' = remConn
                  /\ connConsumed' = connConsumed
       /\ sOut' = [sOut EXCEPT ![s] = sOut[s] + len]
       /\ IF ~endStream /\ ShouldRelease(sConsumed[s], remStream, StreamCap)
             THEN /\ sWin' = [sWin EXCEPT ![s] = remStream + sConsumed[s]]
                  /\ sConsumed' = [sConsumed EXCEPT ![s] = 0]
             ELSE /\ sWin' = [sWin EXCEPT ![s] = remStream]
                  /\ sConsumed' = sConsumed
       /\ state' = [state EXCEPT ![s] = nextState]
    /\ UNCHANGED <<inTable, sReleased>>

\* Handler consumes `n` octets via replenishReceiveWindow(s, consumed: n) (over-reporting clamped).
Replenish(s, n) ==
    /\ inTable[s]
    /\ n >= 1
    /\ LET credit == IF n < sOut[s] THEN n ELSE sOut[s] IN
       LET ended == state[s] \in {"halfClosedRemote", "closed"} IN
       LET newSOut == sOut[s] - credit IN
       LET newSAcc == sConsumed[s] + credit IN
       /\ credit > 0
       /\ CreditConn(credit)
       /\ sOut' = [sOut EXCEPT ![s] = newSOut]
       /\ IF ~ended /\ ShouldRelease(newSAcc, sWin[s], StreamCap)
             THEN /\ sWin' = [sWin EXCEPT ![s] = sWin[s] + newSAcc]
                  /\ sConsumed' = [sConsumed EXCEPT ![s] = 0]
             ELSE /\ sWin' = sWin
                  /\ sConsumed' = [sConsumed EXCEPT ![s] = newSAcc]
    /\ UNCHANGED <<state, inTable, sReleased>>

\* Driver explicitly calls releaseReceiveWindow(of: s) (idempotent, returns stream's credit to connection).
ReleaseStreamWindow(s) ==
    /\ inTable[s]
    /\ CreditConn(sOut[s])
    /\ sOut' = [sOut EXCEPT ![s] = 0]
    /\ sReleased' = [sReleased EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<state, inTable, sWin, sConsumed>>

\* Server sends final END_STREAM (respond / endStream / closeTunnel).
\* If stream reaches "closed", it is retired via `retire(...)`, returning any remaining sOut[s] to connWin.
ServerEndStream(s) ==
    /\ inTable[s]
    /\ state[s] \in {"open", "halfClosedRemote"}
    /\ IF state[s] = "open"
          THEN /\ state' = [state EXCEPT ![s] = "halfClosedLocal"]
               /\ UNCHANGED <<inTable, connWin, connOut, connConsumed, sWin, sOut, sConsumed, sReleased>>
          ELSE /\ state' = [state EXCEPT ![s] = "closed"]
               /\ inTable' = [inTable EXCEPT ![s] = FALSE]
               /\ CreditConn(sOut[s])
               /\ sOut' = [sOut EXCEPT ![s] = 0]
               /\ UNCHANGED <<sWin, sConsumed, sReleased>>

\* Stream-scoped error (flowControlError, enhanceYourCalm, streamClosed, malformed trailer) or peer RST_STREAM:
\* Must keep `record` reachable by `retireStream` so `sOut[s]` is always returned to the connection window.
StreamErrorOrReset(s) ==
    /\ inTable[s]
    /\ state' = [state EXCEPT ![s] = "closed"]
    /\ inTable' = [inTable EXCEPT ![s] = FALSE]
    /\ CreditConn(sOut[s])
    /\ sOut' = [sOut EXCEPT ![s] = 0]
    /\ UNCHANGED <<sWin, sConsumed, sReleased>>

DoneStutter ==
    /\ \A s \in Streams : state[s] = "closed" /\ ~inTable[s]
    /\ UNCHANGED vars

Next ==
    \/ DoneStutter
    \/ \E s \in Streams :
        \/ OpenStream(s, FALSE)
        \/ OpenStream(s, TRUE)
        \/ \E len \in 1..StreamCap : RecvData(s, len, FALSE) \/ RecvData(s, len, TRUE)
        \/ \E n \in 1..StreamCap : Replenish(s, n)
        \/ ReleaseStreamWindow(s)
        \/ ServerEndStream(s)
        \/ StreamErrorOrReset(s)

Spec == Init /\ [][Next]_vars

ActiveStreams == {s \in Streams : inTable[s]}

TypeOK ==
    /\ state \in [Streams -> {"idle", "open", "halfClosedRemote", "halfClosedLocal", "closed"}]
    /\ inTable \in [Streams -> BOOLEAN]
    /\ connWin \in 0..ConnCap
    /\ connOut \in 0..ConnCap
    /\ connConsumed \in 0..ConnCap
    /\ \A s \in Streams : sWin[s] \in 0..StreamCap /\ sOut[s] \in 0..StreamCap /\ sConsumed[s] \in 0..StreamCap

\* Exact connection receive-window conservation: never leaks headroom, never manufactures window.
ConnectionWindowConservation ==
    connWin + connOut + connConsumed = ConnCap

\* Connection outstanding credit always equals the exact sum of live streams' unconsumed octets.
\* Violated immediately if any stream-error or close path drops a StreamRecord without retiring its credit.
OutstandingMatchesActiveStreams ==
    /\ (\A s \in Streams : (~inTable[s]) => sOut[s] = 0)
    /\ connOut = sOut["s1"] + sOut["s2"]

\* Per-stream receive-window conservation while the stream has not explicitly released its window.
StreamWindowConservation ==
    \A s \in ActiveStreams : (~sReleased[s]) => (sWin[s] + sOut[s] + sConsumed[s] = StreamCap)

\* Hard memory watermark: unconsumed application bytes never exceed the configured window caps.
BoundedUnconsumedMemory ==
    /\ connOut <= ConnCap
    /\ \A s \in Streams : sOut[s] <= StreamCap

\* Anti-stall liveness safety: accrued connection credit never sits unreleased past the half-window threshold.
AntiStallThreshold ==
    ~ShouldRelease(connConsumed, connWin, ConnCap)

====
