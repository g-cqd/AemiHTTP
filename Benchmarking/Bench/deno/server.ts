// server.ts — Deno `Deno.serve` baseline for the consolidated battletest.
//
// Deno's built-in server (hyper underneath, V8 on top), implementing the shared parity route set (/,
// /json, /payload, /hello/<name>, POST /echo, /health) so every server runs an identical workload under
// the same load generator. One isolate — as the Bun and Node peers run; `deno serve --parallel` would
// be a different subject. Port from argv (default 8090).
const port = Number(Deno.args[0] ?? 8090);
const payload = "from-scratch swift http server. ".repeat(32); // 32 × 32 B = 1024 B
const TEXT = { "Content-Type": "text/plain; charset=utf-8" };
const JSON_CT = { "Content-Type": "application/json" };

Deno.serve({ port, hostname: "127.0.0.1", onListen() {} }, async (req) => {
  const url = new URL(req.url);
  const path = url.pathname;
  if (path === "/") return new Response("Hello from the Deno baseline.\n", { headers: TEXT });
  if (path === "/health") return new Response("OK\n", { headers: TEXT });
  // The framework-floor parity route: byte-identical on every server in the field.
  if (path === "/plaintext") return new Response("Hello, World!", { headers: TEXT });
  if (path === "/json") return new Response('{"message":"Hello, World!"}', { headers: JSON_CT });
  if (path === "/payload") return new Response(payload, { headers: TEXT });
  if (path.startsWith("/hello/")) {
    const name = path.slice("/hello/".length);
    const greeting = url.searchParams.get("greeting") ?? "Hello";
    return new Response(`${greeting}, ${name}!\n`, { headers: TEXT });
  }
  if (path === "/echo" && req.method === "POST") {
    return new Response(await req.arrayBuffer(), { headers: JSON_CT });
  }
  return new Response("Not Found", { status: 404, headers: TEXT });
});
