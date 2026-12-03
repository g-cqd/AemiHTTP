//
//  ServerNode.swift
//  HTTPServer
//
//  Building blocks of the declarative ``ServerDefinition`` DSL: routes, nested path groups,
//  middlewares, static-file mounts, and async-resolved dynamic fragments (``AsyncNode``).
//

public import HTTPCore

/// One declarative element inside a ``ServerDefinition`` builder block.
public enum ServerNode: Sendable {
    /// A single route entry.
    case route(Route)
    /// Multiple routes flattened in order.
    case routes([Route])
    /// One middleware layer applied outermost-first to the whole definition.
    case middleware(any HTTPMiddleware)
    /// Multiple middleware layers applied in order.
    case middlewares([any HTTPMiddleware])
    /// An async factory evaluated when ``ServerDefinition/build(_:)`` runs (supports async config
    /// loading, feature-flag checks, or upstream service discovery inside the DSL).
    case async(@Sendable () async throws -> [Self])

    /// Declares a `GET` route returning any ``HTTPResponseConvertible``.
    public static func get<R: HTTPResponseConvertible>(
        _ pattern: String,
        handler: @escaping @Sendable (HTTPRequest, RequestBody, RequestContext) async throws -> R
    ) -> Self {
        .route(
            Route.get(pattern) { req, body, ctx in
                await Self.invoke(handler, req: req, body: body, ctx: ctx)
            }
        )
    }

    /// Declares a `GET` route with a single strongly-typed path parameter (`Param: LosslessStringConvertible`),
    /// returning `400 Bad Request` automatically if the captured segment fails to parse as `Param`.
    public static func get<Param: LosslessStringConvertible & Sendable, R: HTTPResponseConvertible>(
        _ pattern: String,
        param name: String,
        as _: Param.Type = Param.self,
        handler: @escaping @Sendable (HTTPRequest, Param, RequestContext) async throws -> R
    ) -> Self {
        .route(
            Route.get(pattern) { req, _, ctx in
                guard let raw = ctx.parameters[name], let value = Param(raw) else {
                    return ServerResponse.problem(
                        HTTPError(
                            .badRequest,
                            detail: "Parameter '\(name)' could not be parsed",
                            title: "Invalid path parameter"
                        )
                    )
                }
                do {
                    return try await handler(req, value, ctx).makeServerResponse()
                }
                catch {
                    return Self.mapError(error)
                }
            }
        )
    }

    /// Declares a `POST` route decoding a strongly-typed JSON body via ``AemiJSONBodyDecoder``,
    /// returning `400 Bad Request` on malformed JSON automatically.
    public static func post<Body: Decodable & Sendable, R: HTTPResponseConvertible>(
        _ pattern: String,
        body _: Body.Type,
        handler: @escaping @Sendable (HTTPRequest, Body, RequestContext) async throws -> R
    ) -> Self {
        .route(
            Route.post(pattern) { req, body, ctx in
                let bytes = await body.collect()
                let decoded: Body
                do {
                    decoded = try AemiJSONBodyDecoder<Body>()
                        .decode(
                            bytes, contentType: req.headerFields[.contentType]
                        )
                }
                catch {
                    return ServerResponse.problem(
                        HTTPError(
                            .badRequest,
                            detail: "Request body failed JSON decoding",
                            title: "Invalid JSON body"
                        )
                    )
                }
                do {
                    return try await handler(req, decoded, ctx).makeServerResponse()
                }
                catch {
                    return Self.mapError(error)
                }
            }
        )
    }

    /// Declares a `POST` route returning any ``HTTPResponseConvertible``.
    public static func post<R: HTTPResponseConvertible>(
        _ pattern: String,
        handler: @escaping @Sendable (HTTPRequest, RequestBody, RequestContext) async throws -> R
    ) -> Self {
        .route(
            Route.post(pattern) { req, body, ctx in
                await Self.invoke(handler, req: req, body: body, ctx: ctx)
            }
        )
    }

    /// Groups nested routes under `prefix` (supporting `for` / `if` inside the builder).
    public static func group(
        _ prefix: String,
        @RouteBuilder _ routes: () -> [Route]
    ) -> Self {
        .routes(RouteGroup(prefix, routes).flattened)
    }

    /// Registers one middleware layer.
    public static func use(_ middleware: any HTTPMiddleware) -> Self {
        .middleware(middleware)
    }

    /// Registers an async-resolved fragment inside the declarative tree.
    public static func resolve(
        _ factory: @escaping @Sendable () async throws -> [Self]
    ) -> Self {
        .async(factory)
    }

    private static func invoke<R: HTTPResponseConvertible>(
        _ handler: @Sendable (HTTPRequest, RequestBody, RequestContext) async throws -> R,
        req: HTTPRequest,
        body: RequestBody,
        ctx: RequestContext
    ) async -> ServerResponse {
        do {
            return try await handler(req, body, ctx).makeServerResponse()
        }
        catch {
            return mapError(error)
        }
    }

    private static func mapError(_ error: any Error) -> ServerResponse {
        if let httpError = error as? HTTPError {
            return ServerResponse.problem(httpError)
        }
        return ServerResponse.problem(
            HTTPError(.internalServerError, title: "Internal Server Error")
        )
    }
}
