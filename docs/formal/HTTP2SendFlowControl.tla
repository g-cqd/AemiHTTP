---- MODULE HTTP2SendFlowControl ----
\* Stateful RFC 9113 §6.9 send-side flow-control, negative stream windows after
\* SETTINGS_INITIAL_WINDOW_SIZE shrink (§6.9.2), atomic overflow rejection, and RFC 9218 §4
\* priority-ordered flush model, hand-written from Sources/Protocols/HTTP2/HTTP2Connection+FlowControl.swift
\* and Sources/Protocols/HTTP2/HTTP2FlowControlWindow.swift.
\*
\* Models two concurrent streams with distinct urgencies (`s1` urgency 0 = high, `s2` urgency 1 = low)
\* sharing `connWin`, with bounded pending response bytes and SETTINGS_INITIAL_WINDOW_SIZE shifts.
\* Proves:
\*   - BoundedWindows: connWin and stream send windows never exceed MaxWin (2^31-1 modeled as MaxWin)
\*   - SentNeverExceedsQueued: total sent octets never exceed queued octets and match buffer progress
\*   - NoStalledFlush: whenever connWin > 0 and a stream has pending > 0 and sWin[s] > 0, no flush
\*     step leaves ready work unserved (atomic shift + priority flush)
\*   - PriorityBeforeLow: when both streams are ready and connWin is scarce, high-urgency s1 is
\*     served before low-urgency s2.
EXTENDS Naturals

CONSTANTS MaxWin, InitWin

Streams == {"s1", "s2"}

VARIABLES connWin,       \* connectionSendWindow (0..MaxWin)
          sWin,          \* per-stream sendWindow (-MaxWin..MaxWin, may go negative on SETTINGS shrink)
          pending,       \* per-stream remaining unsent bytes
          sent,          \* per-stream bytes emitted on the wire
          queued,        \* per-stream total bytes queued by the application
          peerInitWin,   \* remoteSettings.initialWindowSize
          errOverflow,   \* TRUE iff a SETTINGS shift overflowed (connection FLOW_CONTROL_ERROR)
          lastFlushed    \* "none", "s1", "s2", or "both"

vars == <<connWin, sWin, pending, sent, queued, peerInitWin, errOverflow, lastFlushed>>

Avail(w) == IF w > 0 THEN w ELSE 0
Min2(a, b) == IF a < b THEN a ELSE b

\* Drain s1 (urgency 0) then s2 (urgency 1) from (cw, sw, pend), returning how much each sends.
Send1(cw, sw1, p1) == Min2(Avail(cw), Min2(Avail(sw1), p1))
Send2(cw, sw1, p1, sw2, p2) ==
    LET d1 == Send1(cw, sw1, p1) IN
    Min2(Avail(cw - d1), Min2(Avail(sw2), p2))

Init ==
    /\ connWin = InitWin
    /\ sWin = [s \in Streams |-> InitWin]
    /\ pending = [s \in Streams |-> 0]
    /\ sent = [s \in Streams |-> 0]
    /\ queued = [s \in Streams |-> 0]
    /\ peerInitWin = InitWin
    /\ errOverflow = FALSE
    /\ lastFlushed = "none"

\* Application queues `n` response bytes on stream `s` and immediately flushes what the windows allow.
QueueAndFlush(s, n) ==
    /\ ~errOverflow
    /\ n \in 1..2
    /\ queued[s] + n <= 2
    /\ LET newP == pending[s] + n IN
       LET grant == Min2(Avail(connWin), Min2(Avail(sWin[s]), newP)) IN
       /\ connWin' = connWin - grant
       /\ sWin' = [sWin EXCEPT ![s] = sWin[s] - grant]
       /\ pending' = [pending EXCEPT ![s] = newP - grant]
       /\ sent' = [sent EXCEPT ![s] = sent[s] + grant]
       /\ queued' = [queued EXCEPT ![s] = queued[s] + n]
       /\ lastFlushed' = IF grant > 0 THEN s ELSE "none"
    /\ UNCHANGED <<peerInitWin, errOverflow>>

\* Peer sends stream-0 WINDOW_UPDATE(inc): increases connWin (if <= MaxWin) and flushes in
\* urgency order (s1 before s2).
ConnWindowUpdate(inc) ==
    /\ ~errOverflow
    /\ inc \in 1..2
    /\ connWin + inc <= MaxWin
    /\ LET cw == connWin + inc IN
       LET d1 == Send1(cw, sWin["s1"], pending["s1"]) IN
       LET d2 == Send2(cw, sWin["s1"], pending["s1"], sWin["s2"], pending["s2"]) IN
       /\ connWin' = cw - d1 - d2
       /\ sWin' = [x \in Streams |-> IF x = "s1" THEN sWin["s1"] - d1 ELSE sWin["s2"] - d2]
       /\ pending' = [x \in Streams |-> IF x = "s1" THEN pending["s1"] - d1 ELSE pending["s2"] - d2]
       /\ sent' = [x \in Streams |-> IF x = "s1" THEN sent["s1"] + d1 ELSE sent["s2"] + d2]
       /\ lastFlushed' = IF d1 > 0 /\ d2 > 0 THEN "both" ELSE IF d1 > 0 THEN "s1" ELSE IF d2 > 0 THEN "s2" ELSE "none"
    /\ UNCHANGED <<queued, peerInitWin, errOverflow>>

\* Peer sends stream-level WINDOW_UPDATE(s, inc).
StreamWindowUpdate(s, inc) ==
    /\ ~errOverflow
    /\ inc \in 1..2
    /\ sWin[s] + inc <= MaxWin
    /\ LET sw == sWin[s] + inc IN
       LET grant == Min2(Avail(connWin), Min2(Avail(sw), pending[s])) IN
       /\ connWin' = connWin - grant
       /\ sWin' = [sWin EXCEPT ![s] = sw - grant]
       /\ pending' = [pending EXCEPT ![s] = pending[s] - grant]
       /\ sent' = [sent EXCEPT ![s] = sent[s] + grant]
       /\ lastFlushed' = IF grant > 0 THEN s ELSE "none"
    /\ UNCHANGED <<queued, peerInitWin, errOverflow>>

\* Peer updates SETTINGS_INITIAL_WINDOW_SIZE to `newInit`:
\* Atomic two-phase check: if ANY stream would overflow MaxWin, reject without emitting any DATA;
\* otherwise shift every stream window and flush in RFC 9218 urgency order (s1 before s2).
SettingsShift(newInit) ==
    /\ ~errOverflow
    /\ newInit \in 0..MaxWin
    /\ newInit /= peerInitWin
    /\ LET delta == newInit - peerInitWin IN
       LET sw1 == sWin["s1"] + delta IN
       LET sw2 == sWin["s2"] + delta IN
       IF sw1 > MaxWin \/ sw2 > MaxWin
          THEN /\ errOverflow' = TRUE
               /\ UNCHANGED <<connWin, sWin, pending, sent, queued, peerInitWin, lastFlushed>>
          ELSE /\ LET d1 == Send1(connWin, sw1, pending["s1"]) IN
                  LET d2 == Send2(connWin, sw1, pending["s1"], sw2, pending["s2"]) IN
                  /\ connWin' = connWin - d1 - d2
                  /\ sWin' = [x \in Streams |-> IF x = "s1" THEN sw1 - d1 ELSE sw2 - d2]
                  /\ pending' = [x \in Streams |-> IF x = "s1" THEN pending["s1"] - d1 ELSE pending["s2"] - d2]
                  /\ sent' = [x \in Streams |-> IF x = "s1" THEN sent["s1"] + d1 ELSE sent["s2"] + d2]
                  /\ peerInitWin' = newInit
                  /\ lastFlushed' = IF d1 > 0 /\ d2 > 0 THEN "both" ELSE IF d1 > 0 THEN "s1" ELSE IF d2 > 0 THEN "s2" ELSE "none"
                  /\ UNCHANGED <<queued, errOverflow>>

DoneStutter ==
    /\ UNCHANGED vars

Next ==
    \/ DoneStutter
    \/ \E s \in Streams : \E n \in 1..2 : QueueAndFlush(s, n)
    \/ \E inc \in 1..2 : ConnWindowUpdate(inc)
    \/ \E s \in Streams : \E inc \in 1..2 : StreamWindowUpdate(s, inc)
    \/ \E newInit \in 0..MaxWin : SettingsShift(newInit)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ connWin \in 0..MaxWin
    /\ \A s \in Streams : sWin[s] >= 0 - MaxWin /\ sWin[s] <= MaxWin
    /\ \A s \in Streams : pending[s] \in 0..2 /\ sent[s] \in 0..2 /\ queued[s] \in 0..2
    /\ peerInitWin \in 0..MaxWin
    /\ errOverflow \in BOOLEAN

\* Exact byte conservation: every queued byte is either sent or still pending.
SendByteConservation ==
    \A s \in Streams : sent[s] + pending[s] = queued[s]

\* Neither connection window nor any stream window ever exceeds MaxWin (RFC 9113 §6.9.1 / §6.9.2).
BoundedSendWindows ==
    /\ connWin >= 0 /\ connWin <= MaxWin
    /\ \A s \in Streams : sWin[s] <= MaxWin

\* No ready stream is ever left stalled while connection window has headroom.
NoStalledReadyStream ==
    (~errOverflow) =>
        (\A s \in Streams : (pending[s] > 0 /\ sWin[s] > 0) => connWin = 0)

\* Priority invariant: low-urgency s2 never advances while high-urgency s1 still has ready bytes
\* and connection headroom remained when s2 ran.
PriorityUrgencyOrder ==
    (~errOverflow /\ lastFlushed = "s2") => (pending["s1"] = 0 \/ sWin["s1"] <= 0)

====
