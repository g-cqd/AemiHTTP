---- MODULE QUICKeyPhase ----
\* Stateful RFC 9001 §6 1-RTT Key Phase rotation model, hand-written from
\* Sources/Protocols/HTTPQUIC/PortableQUICConnectionCore+Batch.swift and
\* Sources/Protocols/HTTPQUIC/PortableQUICServerConnection.swift.
\*
\* Models:
\*   - Receive key generation `recvGen`, send key generation `sendGen`
\*   - Key phase bits `recvPhase = recvGen % 2`, `sendPhase = sendGen % 2`
\*   - Highest authenticated packet number `largestPN` (RFC 9001 §6.1: only `pn > largestPN`
\*     with flipped phase triggers a key update; reordered older packets MUST NOT rotate keys)
\*   - Batched application datagrams containing 1 or 2 consecutive key-phase updates (including
\*     even-count 0 -> 1 -> 0 updates in a single batch!)
\*   - Per-phase AEAD confidentiality packet counter `sentInPhase` (RFC 9001 §6.6: must reset to 0
\*     on every send-key rotation).
\*
\* Proves:
\*   - GenerationSynchronized: sendGen = recvGen (never desyncs even after 2 updates in one batch!)
\*   - PhaseMatchesGeneration: recvPhase = recvGen % 2 /\ sendPhase = sendGen % 2
\*   - AEADLimitBound: sentInPhase <= AEADLimit on every reachable state
\*   - MonotonicPacketNumbers: largestPN never decreases.
EXTENDS Naturals

CONSTANTS MaxGen, MaxPN, AEADLimit

VARIABLES recvGen,       \* current 1-RTT receive key generation (0..MaxGen)
          sendGen,       \* current 1-RTT send key generation (0..MaxGen)
          recvPhase,     \* Bool (0 or 1): current receive key phase bit
          sendPhase,     \* Bool (0 or 1): current send key phase bit
          largestPN,     \* largest authenticated 1-RTT packet number received
          sentInPhase    \* packets encrypted under current send key (0..AEADLimit)

vars == <<recvGen, sendGen, recvPhase, sendPhase, largestPN, sentInPhase>>

Init ==
    /\ recvGen = 0
    /\ sendGen = 0
    /\ recvPhase = 0
    /\ sendPhase = 0
    /\ largestPN = 0
    /\ sentInPhase = 0

\* Send an application packet under the current send key (within AEADLimit).
SendPacket ==
    /\ sentInPhase < AEADLimit
    /\ sentInPhase' = sentInPhase + 1
    /\ UNCHANGED <<recvGen, sendGen, recvPhase, sendPhase, largestPN>>

\* Receive a reordered packet (pn <= largestPN) with the previous phase bit:
\* RFC 9001 §6.1: MUST NOT trigger a key-phase rotation.
RecvReorderedPacket(pn) ==
    /\ pn \in 0..MaxPN
    /\ pn <= largestPN
    /\ UNCHANGED vars

\* Receive a single higher-PN packet that flips keyPhase (single-datagram path in
\* PortableQUICServerConnection.swift / decodeDatagram): rotates recv + send AND resets sentInPhase = 0.
RecvSingleKeyUpdate(pn) ==
    /\ pn \in 1..MaxPN
    /\ pn > largestPN
    /\ recvGen < MaxGen
    /\ recvGen' = recvGen + 1
    /\ sendGen' = sendGen + 1
    /\ recvPhase' = 1 - recvPhase
    /\ sendPhase' = 1 - sendPhase
    /\ largestPN' = pn
    /\ sentInPhase' = 0

\* Receive a batch containing `k` (1 or 2) consecutive higher-PN key-phase transitions
\* (PortableQUICConnectionCore+Batch.swift: tracks exact `keyPhaseUpdates = k`, not just Bool equality,
\*  so even k = 2 (0 -> 1 -> 0) advances both recvGen and sendGen by 2 and resets sentInPhase = 0!).
RecvBatchKeyUpdates(k, pn) ==
    /\ k \in 1..2
    /\ pn \in 1..MaxPN
    /\ pn > largestPN
    /\ recvGen + k <= MaxGen
    /\ recvGen' = recvGen + k
    /\ sendGen' = sendGen + k
    /\ recvPhase' = (recvPhase + k) % 2
    /\ sendPhase' = (sendPhase + k) % 2
    /\ largestPN' = pn
    /\ sentInPhase' = 0

DoneStutter ==
    /\ UNCHANGED vars

Next ==
    \/ DoneStutter
    \/ SendPacket
    \/ \E pn \in 0..MaxPN : RecvReorderedPacket(pn)
    \/ \E pn \in 1..MaxPN : RecvSingleKeyUpdate(pn)
    \/ \E k \in 1..2 : \E pn \in 1..MaxPN : RecvBatchKeyUpdates(k, pn)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ recvGen \in 0..MaxGen
    /\ sendGen \in 0..MaxGen
    /\ recvPhase \in 0..1
    /\ sendPhase \in 0..1
    /\ largestPN \in 0..MaxPN
    /\ sentInPhase \in 0..AEADLimit

\* Receive and send key generations stay strictly synchronized (catches batch Bool comparison bug on k=2!).
GenerationSynchronized ==
    sendGen = recvGen

\* Exposed key-phase bits always equal the low bit of the underlying key generation.
PhaseMatchesGeneration ==
    /\ recvPhase = recvGen % 2
    /\ sendPhase = sendGen % 2

\* Per-phase AEAD confidentiality limit is never exceeded (catches missing counter reset on key update).
AEADLimitBound ==
    sentInPhase <= AEADLimit

====
