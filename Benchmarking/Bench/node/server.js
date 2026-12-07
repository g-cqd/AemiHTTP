// server.js — Node.js `node:http` baseline for the consolidated battletest.
//
// Node's built-in HTTP server (llhttp + libuv), implementing the shared parity route set (/, /json,
// /payload, /hello/<name>, POST /echo, /health) so every server runs an identical workload under the
// same load generator. One process, one event loop — as the Bun and Deno peers run; `node:cluster`
// across cores would be a different subject. Port from argv (default 8089).
"use strict";
const http = require("node:http");

const port = Number(process.argv[2] ?? 8089);
const payload = "from-scratch swift http server. ".repeat(32); // 32 × 32 B = 1024 B
const TEXT = "text/plain; charset=utf-8";
const JSON_CT = "application/json";

function send(res, status, type, body) {
  res.writeHead(status, { "Content-Type": type, "Content-Length": Buffer.byteLength(body) });
  res.end(body);
}

http
  .createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    const path = url.pathname;
    if (path === "/") return send(res, 200, TEXT, "Hello from the Node baseline.\n");
    if (path === "/health") return send(res, 200, TEXT, "OK\n");
    // The framework-floor parity route: byte-identical on every server in the field.
    if (path === "/plaintext") return send(res, 200, TEXT, "Hello, World!");
    if (path === "/json") return send(res, 200, JSON_CT, '{"message":"Hello, World!"}');
    if (path === "/payload") return send(res, 200, TEXT, payload);
    if (path.startsWith("/hello/")) {
      const name = path.slice("/hello/".length);
      const greeting = url.searchParams.get("greeting") ?? "Hello";
      return send(res, 200, TEXT, `${greeting}, ${name}!\n`);
    }
    if (path === "/echo" && req.method === "POST") {
      const chunks = [];
      req.on("data", (chunk) => chunks.push(chunk));
      req.on("end", () => {
        const body = Buffer.concat(chunks);
        res.writeHead(200, { "Content-Type": JSON_CT, "Content-Length": body.length });
        res.end(body);
      });
      return;
    }
    send(res, 404, TEXT, "Not Found");
  })
  .listen(port, "127.0.0.1");
