//
//  MiddlewarePipeline.swift
//  HTTPServer
//
//  Compile-time strongly-typed middleware composition backed by flattened ``CompiledPipeline``
//  execution: collapses consecutive synchronous/conditional-async middlewares into a single
//  zero-allocation pre/post loop around one `await` into the terminal responder and caches the
//  innermost ``RouteResolver`` directly (O(1) `match`, 8-byte reference size).
//

/// Composes one concrete ``HTTPMiddleware`` around ``HTTPResponder``, flattening nested chains
/// into a single compiled pipeline and caching the innermost ``RouteResolver`` directly.
public final class LayeredResponder<Layer: HTTPMiddleware, Next: HTTPResponder>:
    PipelineIntrospectable
{
    @usableFromInline
    let layer: Layer
    @usableFromInline
    let next: Next
    @usableFromInline
    let compiledPipeline: CompiledPipeline

    /// Wraps `next` with `layer`.
    public init(_ layer: Layer, wrapping next: Next) {
        self.layer = layer
        self.next = next
        self.compiledPipeline = CompiledPipeline(
            prepending: [CompiledStage.compile(layer)],
            to: next
        )
    }

    deinit {
        // No teardown beyond ARC.
    }
}

extension HTTPResponder {
    /// Statically wraps `self` with `middleware` without type-erasing either side.
    ///
    /// Chain calls outward-in for a flattened, zero-async-overhead middleware stack:
    /// ```swift
    /// let app = router
    ///     .layered(with: CompressionMiddleware())
    ///     .layered(with: SecurityHeadersMiddleware())
    ///     .layered(with: DateHeaderMiddleware())
    /// ```
    public func layered<M: HTTPMiddleware>(with middleware: M) -> LayeredResponder<M, Self> {
        LayeredResponder(middleware, wrapping: self)
    }
}
