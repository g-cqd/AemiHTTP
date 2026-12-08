//
//  KqueueSend.swift
//  HTTPTransport
//
//  The event-driven send steps of the kqueue-backed connections (``POSIXKqueueConnection`` and
//  ``SwiftSystemConnection``): `write(2)`, `writev(2)` and Darwin `sendfile(2)`, each re-arming on
//  writability when the socket buffer fills. Every syscall and registration goes through the
//  connection's ``DescriptorGate`` (CWE-672); completion, re-arming and the drain loops are the shared
//  ``SendPump``.
//

#if canImport(Darwin)
    internal import Darwin
    internal import HTTPCore

    /// Send steps for any connection served by a ``KqueueEventLoop``.
    enum KqueueSend {
        /// One event-driven `sendfile(2)` pump step — Darwin semantics: `-1`/`EAGAIN` with the
        /// partial count in `len`; `EINTR` likewise reports the progress made.
        static func sendFileRemaining(
            file: Int32,
            offset: Int,
            remaining: Int,
            gate: DescriptorGate,
            eventLoop: KqueueEventLoop,
            once: OnceResumer<Void>
        ) {
            let step = gate.withOpen { socket -> SendStep in
                var offset = offset
                var remaining = remaining
                while remaining > 0 {
                    var span = off_t(remaining)
                    let result = unsafe sendfile(file, socket, off_t(offset), &span, nil, 0)
                    offset += Int(span)
                    remaining -= Int(span)
                    if result == 0 || errno == EINTR {
                        // All of `span` sent, or interrupted after it: send the rest (audit T-F3).
                        continue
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

        static func writeRemaining(
            bytes: [UInt8],
            offset: Int,
            gate: DescriptorGate,
            eventLoop: KqueueEventLoop,
            once: OnceResumer<Void>
        ) {
            let step = gate.withOpen { descriptor in
                unsafe SendPump.drain(bytes, from: offset) { base, count in
                    unsafe write(descriptor, base, count)
                }
            }
            SendPump.finish(step, syscall: "write", once: once) { next in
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

        /// Writes `head` then `body` via `writev`, advancing one combined offset across the two
        /// buffers and re-arming on writability when the socket buffer fills.
        static func writevRemaining(
            head: [UInt8],
            body: [UInt8],
            offset: Int,
            gate: DescriptorGate,
            eventLoop: KqueueEventLoop,
            once: OnceResumer<Void>
        ) {
            let step = gate.withOpen { descriptor in
                unsafe SendPump.drain(head: head, body: body, from: offset) { vectors in
                    unsafe writev(descriptor, &vectors, Int32(vectors.count))
                }
            }
            SendPump.finish(step, syscall: "writev", once: once) { next in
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
    }
#endif
