# HTTP client benchmark

AemiHTTP's `HTTPClient` beside the clients people use, against one neutral server, under one contract, on the
same machine in the same run. `Benchmarking/Bench` measures servers under a fixed load generator; this measures
clients under a fixed server.

```sh
./Benchmarking/Clients/run.py                  # every client whose toolchain is installed
CLIENTS="aemihttp urlsession go-net-http" PROTOCOLS="h2 h3" ROUNDS=5 ./Benchmarking/Clients/run.py
```

Results go to `Benchmarking/Clients/results/clients-<timestamp>/` (git-ignored): `results.json` with every raw
sample, round and host reading, and `SUMMARY.md` with the medians.

## The server

`server/` is Go's `net/http`, which no client under test is built on, plus quic-go for HTTP/3. It serves cleartext
HTTP/1.1 on one port and TLS (ALPN `h2`, `http/1.1`) and QUIC on another, with a CA the runner mints for each run:

| route | answer |
|---|---|
| `GET /plaintext` | 13 bytes: the per-request floor |
| `GET /bytes/<n>` | `n` bytes from one preallocated buffer: throughput |
| `POST /echo` | the request body |
| `GET /stats` | requests per protocol since the last `?reset=1` |

## The contract

Every client is a program that takes

```
<warm|concurrent|download|cold> <url> <h1|h2|h3> <ca.pem|-> <n> <c>
```

and prints one JSON line: `samples_us` (one per request, or per download), `elapsed_us` and `cpu_us` over the
measured part only, `requests`, `bytes`, `errors`. It trusts only the given CA (`-` means the system's), counts
the body's bytes as it streams, and treats a non-2xx status as an error. A client that cannot speak the protocol
asked for exits 3: the cell is N/A, never a fallback measured under the wrong name.

| scenario | what it measures | default |
|---|---|---|
| `warm` | one reused connection, sequential requests to `/plaintext`, after 100 unmeasured ones | n = 2000 |
| `concurrent` | `c` requests in flight on one client, after each opened its connection | n = 20000, c = 64 |
| `download` | `/bytes/64 MiB`, sequentially, after one unmeasured | n = 5 |
| `cold` | a new client per request: resolution, connection, handshake | n = 50 |

`h1c` is HTTP/1.1 in cleartext; `h1`, `h2` and `h3` are HTTP/1.1 and HTTP/2 over TLS, and HTTP/3 over QUIC.

## What keeps it honest

- **Protocol gate.** Before measuring, every client runs a few requests per protocol while the server counts the
  protocol that carried them. A client that cannot speak a protocol is N/A; one that speaks another is excluded.
- **Same server, same box, same run.** Each round runs every client in a fresh shuffled order, so none is always
  first (cold caches) or last (heat).
- **Host state.** Each round records the load average and the CPU used outside the run at its start and end. A
  round where that CPU exceeds 15 % of the machine or moves by 10 % is graded `contended`; the summary uses the
  clean rounds, and says so when there were none.
- **Idiomatic use.** Each client is used the way its documentation shows, with its default pool, and only what the
  contract requires configured: protocol, trust, a pool large enough for 64 in flight.

## The clients

| name | stack | h1 | h2 | h3 |
|---|---|---|---|---|
| `aemihttp` | AemiHTTP `HTTPClient`, platform TLS for h1/h2 + portable QUIC (`HTTPQUIC`) for h3 | ✓ | ✓ | ✓ (`HTTPQUIC`) |
| `aemihttp-portable` | the same with the in-house TLS 1.3 stack (`tlsStack = .portable`) | ✓ | ✓ | ✓ (`HTTPQUIC`, via `aemihttp` on Apple) |
| `urlsession` | URLSession, ephemeral session (Apple platforms) | cleartext only | ✓ | ✓ |
| `async-http-client` | AsyncHTTPClient on SwiftNIO | ✓ | ✓ | — |
| `go-net-http` | Go `net/http` | ✓ | ✓ | — |
| `reqwest` | reqwest on hyper and tokio, rustls | ✓ | ✓ | — (unstable in reqwest) |
| `undici` | undici, the client behind Node's `fetch` | ✓ | ✓ | — |
| `bun-fetch` | Bun's built-in `fetch` | ✓ | — | — |
| `httpx` | httpx (async) with `h2` | ✓ | ✓ | — |
| `libcurl` | libcurl from C (easy handle reused; `curl_multi` for concurrency) | ✓ | ✓ | if built with it |
| `gun` | Erlang's gun | ✓ | ✓ | — |

Caveats a reader should know:

- **URLSession** negotiates HTTP/2 whenever the server offers it and has no public way to refuse, so HTTP/1.1 over
  TLS is N/A.
- **gun** has no pool: HTTP/2 workers share one connection's streams, HTTP/1.1 workers get one connection each. Its
  CPU is the VM's runtime counter, which includes the schedulers' default busy-waiting.
- **Runtime start-up is not measured**: the measured part starts after the client exists and has warmed up,
  except in `cold`, where creating the client is part of what is measured.
- The JavaScript and Python clients run on one event loop, as their users run them by default.
