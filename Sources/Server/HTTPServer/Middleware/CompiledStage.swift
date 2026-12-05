//
//  CompiledStage.swift
//  HTTPServer
//
//  One pre-compiled stage in a flattened middleware pipeline plus its low-complexity executor.
//

internal import HTTPCore

/// One pre-compiled stage in a flattened middleware pipeline (constructed once at server startup).
@usableFromInline
enum CompiledStage: Sendable {
    /// Pure response decorator (zero pre-hook, zero per-request allocation).
    case decorate(any ResponseDecoratingMiddleware)
    /// Synchronous gate + response decorator (zero per-request allocation).
    case gate(any SyncGateMiddleware)
    /// Synchronous pre/post observer carrying a stack `UInt64` token (zero per-request allocation).
    case observe(any SyncObservingMiddleware)
    /// Skipped synchronously when `requiresAsyncHandling(for:)` is false; else runs async.
    case conditionalAsync(any ConditionalAsyncMiddleware)
    /// Arbitrary async ``HTTPMiddleware``.
    case async(any HTTPMiddleware)

    /// Compiles `middleware` into its fastest stage representation.
    static func compile(_ middleware: any HTTPMiddleware) -> Self {
        if let decorator = middleware as? any ResponseDecoratingMiddleware {
            return .decorate(decorator)
        }
        if let gate = middleware as? any SyncGateMiddleware {
            return .gate(gate)
        }
        if let observer = middleware as? any SyncObservingMiddleware {
            return .observe(observer)
        }
        if let conditional = middleware as? any ConditionalAsyncMiddleware {
            return .conditionalAsync(conditional)
        }
        return .async(middleware)
    }

    /// Executes `stages` from `startIndex` around `terminal` with zero nested async frames for
    /// non-suspending stages.
    static func execute(
        stages: [Self],
        from startIndex: Int,
        terminal: any HTTPResponder,
        request: HTTPRequest,
        body: RequestBody,
        context: RequestContext
    ) async -> ServerResponse {
        var tokens = ObservationTokenStack()
        var cursor = startIndex
        var produced: ServerResponse?

        while cursor < stages.count {
            let outcome = await advanceStage(
                stages: stages,
                cursor: cursor,
                terminal: terminal,
                request: request,
                body: body,
                context: context,
                tokens: &tokens
            )
            if let response = outcome {
                produced = response
                break
            }
            cursor &+= 1
        }

        var response: ServerResponse
        if let produced {
            response = produced
        }
        else {
            response = await terminal.respond(to: request, body: body, context: context)
        }

        unwindStages(
            stages: stages,
            from: cursor,
            downTo: startIndex,
            response: &response,
            request: request,
            context: context,
            tokens: &tokens
        )
        return response
    }

    private static func advanceStage(
        stages: [Self],
        cursor: Int,
        terminal: any HTTPResponder,
        request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        tokens: inout ObservationTokenStack
    ) async -> ServerResponse? {
        switch stages[cursor] {
            case .decorate:
                return nil
            case .gate(let gate):
                return gate.shortCircuitResponse(for: request, context: context)
            case .observe(let observer):
                tokens.push(observer.beginObservation(request: request, context: context))
                return nil
            case .conditionalAsync(let middleware):
                guard middleware.requiresAsyncHandling(for: request) else {
                    return nil
                }
                let remainder = Remainder(
                    stages: stages, nextIndex: cursor &+ 1, terminal: terminal
                )
                return await middleware.respond(
                    to: request, body: body, context: context, next: remainder
                )
            case .async(let middleware):
                let remainder = Remainder(
                    stages: stages, nextIndex: cursor &+ 1, terminal: terminal
                )
                return await middleware.respond(
                    to: request, body: body, context: context, next: remainder
                )
        }
    }

    private static func unwindStages(
        stages: [Self],
        from high: Int,
        downTo low: Int,
        response: inout ServerResponse,
        request: HTTPRequest,
        context: RequestContext,
        tokens: inout ObservationTokenStack
    ) {
        let pending = high &- low
        if pending >= 2 {
            response.head.headerFields.reserveCapacity(
                response.head.headerFields.count &+ pending &+ 4
            )
        }
        var index = high
        while index > low {
            index &-= 1
            switch stages[index] {
                case .decorate(let decorator):
                    decorator.decorateResponse(&response, request: request, context: context)
                case .gate(let gate):
                    gate.decorateResponse(&response, request: request, context: context)
                case .observe(let observer):
                    observer.endObservation(
                        token: tokens.pop(),
                        request: request,
                        context: context,
                        response: response
                    )
                case .conditionalAsync, .async:
                    break
            }
        }
    }

    /// Lightweight continuation handle passed to an async stage inside a compiled pipeline.
    private struct Remainder: HTTPResponder {
        let stages: [CompiledStage]
        let nextIndex: Int
        let terminal: any HTTPResponder

        func respond(
            to request: HTTPRequest,
            body: RequestBody,
            context: RequestContext
        ) async -> ServerResponse {
            await CompiledStage.execute(
                stages: stages,
                from: nextIndex,
                terminal: terminal,
                request: request,
                body: body,
                context: context
            )
        }
    }

    /// Inline stack storage for up to 4 observation tokens (zero heap allocation on typical stacks).
    private struct ObservationTokenStack {
        private var slot0: UInt64 = 0
        private var slot1: UInt64 = 0
        private var slot2: UInt64 = 0
        private var slot3: UInt64 = 0
        private var overflow: [UInt64] = []
        private var count = 0

        mutating func push(_ value: UInt64) {
            switch count {
                case 0:
                    slot0 = value
                case 1:
                    slot1 = value
                case 2:
                    slot2 = value
                case 3:
                    slot3 = value
                default:
                    overflow.append(value)
            }
            count &+= 1
        }

        mutating func pop() -> UInt64 {
            count &-= 1
            switch count {
                case 0:
                    return slot0
                case 1:
                    return slot1
                case 2:
                    return slot2
                case 3:
                    return slot3
                default:
                    return overflow.removeLast()
            }
        }
    }
}
