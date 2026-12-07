# ADR 0013 — The client reaches origins through HTTP CONNECT and SOCKS5 proxies

- **Status:** Accepted
- **Context date:** 2026-12-07

## Context

`HTTPClient` connected straight to every origin. Behind a corporate proxy, or for a user who routes a tool
through one with `https_proxy`, it could reach nothing; `URLSession` follows the system's proxy settings.

## Decision

1. **`HTTPClientConfiguration.proxy`** is an `HTTPClientProxyPolicy`: `.direct` (the default, the previous
   behaviour), `.server(ProxyHop, bypass:)`, `.environment`, or `.system`.
2. **`.environment` reads curl's variables**, once, when the client is created: `https_proxy` for `https`,
   `http_proxy` for `http` (lower case only, since `HTTP_PROXY` can be set from a CGI request header), then
   `all_proxy`; `no_proxy` lists hosts that go direct. Lower case wins over upper case. Proxy URLs are written as
   curl writes them (`http://`, `socks5://`, `socks5h://`, credentials in the userinfo, port 1080 by default);
   a proxy the client cannot use (`https://`, an unknown scheme) fails the request rather than going direct.
3. **`.system` reads Apple's settings through CFNetwork**: HTTPS, HTTP and SOCKS proxies, the exceptions list,
   and proxy auto-configuration, inline or at a URL (fetched directly, never through a proxy). CFNetwork's PAC
   evaluator understands `PROXY`, `SOCKS` and `DIRECT`; a script that yields nothing usable fails the request.
   Elsewhere `.system` is `.environment`.
4. **The route is decided once per origin** and shared by the request serializer and the connection pool.
5. **`https` goes through a tunnel**: HTTP `CONNECT` (RFC 9110 §9.3.6, Basic credentials per RFC 7617) or SOCKS5
   (RFC 1928, credentials per RFC 1929). The platform TLS stack (ADR 0012) uses Network.framework's
   `ProxyConfiguration`, with failover to a direct connection off; the portable stack runs the handshakes itself
   (`ProxyTunnel`, `ProxyClientConnector`). **`http` through an HTTP proxy** is sent in absolute-form
   (RFC 9112 §3.2.2) with `Proxy-Authorization`.
6. **The address filter is about the target.** With `connectAddressFilter`, the target is resolved and vetted
   locally and the proxy is handed the vetted address, so the proxy has nothing to resolve; the proxy itself is
   the caller's configuration and is dialed as given. `http` then goes through a tunnel too, since an
   absolute-form request would let the proxy resolve the name.
7. **HTTP/3 does not go through a proxy**: an origin with a proxy uses HTTP/2 or HTTP/1.1, and an HTTP/3-only
   client fails.

## Consequences

- Network.framework never proxies a loopback destination, as browsers do not: on the platform stack, a proxy
  configured for `localhost` is not used. The portable stack proxies it.
- Network.framework sends proxy credentials only in answer to a `407` that carries `Proxy-Authenticate`, as
  browsers do; the portable stack sends them with the first `CONNECT`.
- TLS to the proxy itself (`https://` proxies) and proxy failover lists (`PROXY a; PROXY b`) are not supported: the
  first usable proxy is used, and a failure is the request's failure.
