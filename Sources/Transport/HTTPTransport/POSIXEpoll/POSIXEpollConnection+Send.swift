//
//  POSIXEpollConnection+Send.swift
//  HTTPTransport
//
//  The outbound pump of ``POSIXEpollConnection``, split out of the type's own file purely for the
//  400-line cap: the direction-ownership contract (audit F-03) added the lease assertions and the
//  ungated-core split that pushed it over. Nothing here is reachable except through
//  ``POSIXEpollConnection/send(_:)``, ``send(_:_:)`` and ``sendFile(descriptor:offset:length:)``,
//  each of which owns the outbound direction for the whole of the retry loop below — so every
//  re-arm in this file runs under the same lease as the first syscall that started it.
//
//  Each step is event-driven: a full socket buffer re-arms on write readiness and resumes from the
//  advanced offset on a fresh epoll callback, so a hostile peer that never drains cannot grow the
//  stack. Writes carry `MSG_NOSIGNAL` so a peer RST mid-write yields `EPIPE` rather than a fatal
//  `SIGPIPE` (Linux has no `SO_NOSIGPIPE`; audit T-F1).
//
//  Verified on Linux (see ``EpollEventLoop``); gated `#if canImport(Glibc)`.
//
//  Standards: send()/sendmsg()/sendfile() per POSIX.1-2017 (IEEE Std 1003.1-2017) plus the Linux
//  `MSG_NOSIGNAL` extension; TCP (RFC 9293).
//

#if canImport(Glibc) || canImport(Musl)

    internal import CEpoll
    #if canImport(Glibc)
        internal import Glibc
    #else
        internal import Musl
    #endif
    internal import HTTPCore

    extension POSIXEpollConnection {
        // The pump entry points are `internal` rather than `private` only because the file split
        // put them across a file boundary from their callers; `sendScatter` below stays private.

        /// One event-driven `sendfile(2)` pump step — Linux semantics: a positive return is the
        /// (possibly partial) count sent, `0` means the file ended early, `-1`/`EAGAIN` means the
        /// socket buffer is full with nothing sent.
        static func sendFileRemaining(
            file: Int32,
            offset: Int,
            remaining: Int,
            gate: DescriptorGate,
            eventLoop: EpollEventLoop,
            once: OnceResumer<Void>
        ) {
            let step = gate.withOpen { socket -> SendStep in
                var offset = offset
                var remaining = remaining
                while remaining > 0 {
                    let sent = CEpoll_sendfile(
                        socket,
                        file,
                        CLong(offset),
                        CUnsignedLong(remaining)
                    )
                    if sent > 0 {
                        offset += Int(sent)
                        remaining -= Int(sent)
                        continue
                    }
                    if sent == 0 {
                        return .fileEnded(short: remaining)  // never stop silently short (audit F1)
                    }
                    if errno == EINTR {
                        continue  // interrupted before any byte — retry (audit T-F3)
                    }
                    if errno == EAGAIN || errno == EWOULDBLOCK {
                        return .wouldBlock(offset: offset)
                    }
                    return .failed(errno: errno)
                }
                return .done
            }
            // `offset + remaining` is the end of the span; the remainder follows from the new offset.
            let end = offset + remaining
            SendPump.finish(step, syscall: "sendfile", once: once) { next in
                SendPump.armWritable(gate: gate, loop: eventLoop, once: once) {
                    sendFileRemaining(
                        file: file,
                        offset: next,
                        remaining: end - next,
                        gate: gate,
                        eventLoop: eventLoop,
                        once: once
                    )
                }
            }
        }

        /// Writes `bytes[offset...]` with `send(..., MSG_NOSIGNAL)`: a write to a peer that closed its
        /// read end returns EPIPE instead of raising SIGPIPE (Linux's per-call equivalent of Darwin's
        /// SO_NOSIGPIPE — audit T-F1).
        static func writeRemaining(
            bytes: [UInt8],
            offset: Int,
            gate: DescriptorGate,
            eventLoop: EpollEventLoop,
            once: OnceResumer<Void>
        ) {
            let step = gate.withOpen { descriptor in
                unsafe SendPump.drain(bytes, from: offset) { base, count in
                    // Module-qualified libc `send`, not the `send(_:)` instance method, which would shadow it here.
                    #if canImport(Glibc)
                        unsafe Glibc.send(descriptor, base, count, Int32(MSG_NOSIGNAL))
                    #else
                        unsafe Musl.send(descriptor, base, count, Int32(MSG_NOSIGNAL))
                    #endif
                }
            }
            SendPump.finish(step, syscall: "send", once: once) { next in
                SendPump.armWritable(gate: gate, loop: eventLoop, once: once) {
                    writeRemaining(
                        bytes: bytes,
                        offset: next,
                        gate: gate,
                        eventLoop: eventLoop,
                        once: once
                    )
                }
            }
        }

        /// Writes `head` then `body` as one scatter-gather message, advancing one combined offset
        /// across the two buffers and re-arming on writability when the socket buffer fills.
        ///
        /// Uses `sendmsg(..., MSG_NOSIGNAL)` rather than `writev`: `writev` cannot carry
        /// `MSG_NOSIGNAL`, and Linux has no `SO_NOSIGPIPE`, so a bare `writev` would let a peer RST
        /// mid-write raise a fatal `SIGPIPE` (the one-packet DoS audit T-F1 closes).
        static func writevRemaining(
            head: [UInt8],
            body: [UInt8],
            offset: Int,
            gate: DescriptorGate,
            eventLoop: EpollEventLoop,
            once: OnceResumer<Void>
        ) {
            let step = gate.withOpen { descriptor in
                unsafe SendPump.drain(head: head, body: body, from: offset) { vectors in
                    unsafe sendScatter(descriptor, &vectors)
                }
            }
            SendPump.finish(step, syscall: "sendmsg", once: once) { next in
                SendPump.armWritable(gate: gate, loop: eventLoop, once: once) {
                    writevRemaining(
                        head: head,
                        body: body,
                        offset: next,
                        gate: gate,
                        eventLoop: eventLoop,
                        once: once
                    )
                }
            }
        }

        /// Sends one gather vector via `sendmsg(..., MSG_NOSIGNAL)`, returning its raw result.
        ///
        /// `msghdr()` zero-fills the header (no name, no control bytes, no flags); only `msg_iov` and
        /// `msg_iovlen` are set. `MSG_NOSIGNAL` is the per-call SIGPIPE suppression Linux lacks as a
        /// socket option (audit T-F1) — `writev` could not carry it.
        private static func sendScatter(_ descriptor: Int32, _ iovecs: inout [iovec]) -> Int {
            iovecs.withUnsafeMutableBufferPointer { iov -> Int in
                var message = unsafe msghdr()
                unsafe message.msg_iov = iov.baseAddress
                unsafe message.msg_iovlen = .init(iov.count)  // `Int` on glibc, `Int32` on musl
                return unsafe sendmsg(descriptor, &message, Int32(MSG_NOSIGNAL))
            }
        }
    }

#endif
