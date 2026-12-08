# ADR 0016 — Every raw descriptor is used through a gate that close seals

- **Status:** Accepted
- **Context date:** 2026-12-08

## Context

A socket descriptor is a number, and the kernel gives a closed number to the next socket any thread opens. Several
components checked "not closed", then made a syscall or registered readiness interest on their number. When a close
landed in between and another socket took the number, the operation reached that unrelated socket (CWE-672, CWE-362).

It surfaced as failures in unrelated tests running in parallel: a parked send finished its response inside another
connection; a QUIC client's timer wrote a QUIC packet into an HTTP/1.1 client's socket; a write into a socket whose
peer had closed raised SIGPIPE and ended the test process without a report. Checking a closed flag cannot fix this:
the check and the use are two steps.

## Decision

1. **`DescriptorGate` (`HTTPCore`, package access) makes "still open" and "use the number" one step.** Every syscall
   and every readiness registration on a raw descriptor runs inside `gate.withOpen`; close calls `gate.seal()`, which
   waits for the operation in flight and refuses all later ones, before the number is released.
2. **It covers every owner of a raw descriptor:** the kqueue, epoll and swift-system connections, portable TLS, the TCP
   connector's connect wait, and the portable QUIC client and server UDP sockets. The dispatch backbone needs none:
   it already runs every syscall and its close on one serial queue.
3. **Bodies are single non-blocking syscalls or registrations**, so the lock is held for microseconds and never across
   a suspension point.
4. **The kqueue and epoll send pumps share one implementation** (`SendPump`, `KqueueSend`), so the gated pattern is
   written once per syscall family rather than once per connection type.

## Consequences

- `DescriptorReuseTests` (300 connections closing mid-send while other threads recycle the freed numbers) and
  `closedConnectionNeverSendsOnItsNumber` fail without the gate and pass with it.
- Each syscall takes one uncontended lock. Server CPU per request on HTTP/1.1 over kqueue, where every read and write
  goes through the gate, was 25.5–34.3 µs after against 30.7–35.3 µs before (4 interleaved rounds of 100,000 requests at
  64 connections, against the commit before the gate): no measurable cost.
- A new owner of a raw descriptor must use a gate; the pattern is the review rule for transport code.
