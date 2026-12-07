"""httpx (async) under the client benchmark's contract.

    client <warm|concurrent|download|cold> <url> <h1|h2|h3> <ca.pem|-> <n> <c>

One JSON line out. HTTP/1.1, or HTTP/2 through the h2 package; no HTTP/3 (exit 3, N/A).
"""

import asyncio
import json
import resource
import ssl
import sys
import time


def cpu_micros() -> int:
    usage = resource.getrusage(resource.RUSAGE_SELF)
    return int((usage.ru_utime + usage.ru_stime) * 1_000_000)


def now_micros() -> int:
    return time.perf_counter_ns() // 1000


# `result["bytes"] += await fetch(...)` would read the total before the await and lose concurrent
# updates, so each fetch's count is bound first.
async def main() -> None:
    import httpx

    scenario, url, proto, ca = sys.argv[1:5]
    n, c = int(sys.argv[5]), int(sys.argv[6])
    if proto == "h3":
        sys.exit(3)
    verify = True if ca == "-" else ssl.create_default_context(cafile=ca)
    limits = httpx.Limits(max_connections=128, max_keepalive_connections=128)

    def client() -> "httpx.AsyncClient":
        return httpx.AsyncClient(
            http1=proto == "h1", http2=proto == "h2", verify=verify, limits=limits, timeout=60
        )

    async def fetch(session: "httpx.AsyncClient") -> int:
        async with session.stream("GET", url) as response:
            if response.status_code // 100 != 2:
                raise RuntimeError(response.status_code)
            count = 0
            async for chunk in response.aiter_raw():
                count += len(chunk)
            return count

    result = {"samples_us": [], "elapsed_us": 0, "cpu_us": 0, "requests": n, "bytes": 0, "errors": 0}

    async def timed(session: "httpx.AsyncClient") -> None:
        began = now_micros()
        try:
            got = await fetch(session)
            result["bytes"] += got
        except Exception:
            result["errors"] += 1
        result["samples_us"].append(now_micros() - began)

    if scenario in ("warm", "download"):
        async with client() as session:
            for _ in range(1 if scenario == "download" else 100):
                await fetch(session)
            cpu, start = cpu_micros(), now_micros()
            for _ in range(n):
                await timed(session)
            result["elapsed_us"], result["cpu_us"] = now_micros() - start, cpu_micros() - cpu
    elif scenario == "concurrent":
        async with client() as session:
            async def warm() -> None:
                for _ in range(4):
                    await fetch(session)

            await asyncio.gather(*(warm() for _ in range(c)))
            remaining = [n]

            async def worker() -> None:
                while remaining[0] > 0:
                    remaining[0] -= 1
                    try:
                        got = await fetch(session)
                        result["bytes"] += got
                    except Exception:
                        result["errors"] += 1

            cpu, start = cpu_micros(), now_micros()
            await asyncio.gather(*(worker() for _ in range(c)))
            result["elapsed_us"], result["cpu_us"] = now_micros() - start, cpu_micros() - cpu
    elif scenario == "cold":
        for _ in range(3):
            async with client() as session:
                await fetch(session)
        cpu, start = cpu_micros(), now_micros()
        for _ in range(n):
            began = now_micros()
            async with client() as session:
                try:
                    got = await fetch(session)
                    result["bytes"] += got
                except Exception:
                    result["errors"] += 1
            result["samples_us"].append(now_micros() - began)
        result["elapsed_us"], result["cpu_us"] = now_micros() - start, cpu_micros() - cpu
    else:
        sys.exit(2)
    print(json.dumps(result))


asyncio.run(main())
