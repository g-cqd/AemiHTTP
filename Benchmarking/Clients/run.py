#!/usr/bin/env python3
"""Benchmarking/Clients/run.py — HTTP clients against one neutral server, same contract, same box.

Builds every client whose toolchain is present (skipping the others, with the reason), mints a test
CA, starts the Go server (`server/`, cleartext + TLS + QUIC), then:

1. **Protocol gate.** Each (client, protocol) runs a few requests while the server counts the
   protocol that carried them. A client that cannot speak a protocol exits 3 and the cell is N/A;
   one that silently speaks another is excluded. Nothing is measured under the wrong label.
2. **Rounds.** For each scenario and protocol, every admitted client runs once per round, in a fresh
   shuffled order each round, so no client always runs first (warm caches) or last (heat).
3. **Host state.** Each round records the load average and the CPU used by processes outside this
   run, at its start and end; a round whose outside CPU is high or drifts is graded `contended`.

Results go to RESULTS_DIR (default ./results/clients-<timestamp>): results.json with every raw
sample and SUMMARY.md with the medians across rounds.

Environment (all optional): CLIENTS, PROTOCOLS (h1c h1 h2 h3), SCENARIOS (warm concurrent download
cold), ROUNDS (3), WARM_N (2000), CONCURRENT_N (20000), CONCURRENCY (64), DOWNLOAD_BYTES (64 MiB),
DOWNLOAD_N (5), COLD_N (50), RESULTS_DIR, PORT_CLEAR (9180), PORT_TLS (9543), SWIFT_CLIENTS_DIR (where the
Swift clients build, kept between runs: /tmp/swiftpm-build/HTTP-client-bench).
"""

from __future__ import annotations

import json
import os
import random
import shutil
import statistics
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
CLIENTS_DIR = HERE / "clients"


def env(name: str, default: str) -> str:
    return os.environ.get(name, default)


PROTOCOLS = env("PROTOCOLS", "h1c h1 h2 h3").split()
SCENARIOS = env("SCENARIOS", "warm concurrent download cold").split()
ROUNDS = int(env("ROUNDS", "3"))
PORT_CLEAR = int(env("PORT_CLEAR", "9180"))
PORT_TLS = int(env("PORT_TLS", "9543"))
DOWNLOAD_BYTES = int(env("DOWNLOAD_BYTES", str(64 << 20)))
SCENARIO_ARGS = {
    "warm": ("/plaintext", int(env("WARM_N", "2000")), 1),
    "concurrent": ("/plaintext", int(env("CONCURRENT_N", "20000")), int(env("CONCURRENCY", "64"))),
    "download": (f"/bytes/{DOWNLOAD_BYTES}", int(env("DOWNLOAD_N", "5")), 1),
    "cold": ("/plaintext", int(env("COLD_N", "50")), 1),
}
# Outside CPU (fraction of all cores) above which, or drifting by more than which, a round is
# `contended`: the benchmark's own client and server are excluded from the measure.
CONTENTION_CEILING = 0.15
CONTENTION_DRIFT = 0.10
# A cell is killed after this long; a hung client must not hang the run.
CELL_TIMEOUT_S = 600


def log(message: str) -> None:
    print(message, flush=True)


def run(command: list[str], cwd: Path | None = None, log_file: Path | None = None) -> bool:
    """Runs a build step; True when it succeeded. Output goes to `log_file`."""
    with open(log_file or os.devnull, "ab") as sink:
        return subprocess.run(command, cwd=cwd, stdout=sink, stderr=sink).returncode == 0


# ── Clients ──────────────────────────────────────────────────────────────────────────────────────


class Client:
    """A client subject: how to build it, and the command that runs one scenario."""

    def __init__(self, name: str, needs: list[str], command: list[str], env: dict | None = None):
        self.name, self.needs, self.command, self.env = name, needs, command, env or {}

    def available(self) -> str | None:
        missing = [tool for tool in self.needs if shutil.which(tool) is None]
        return f"{', '.join(missing)} not installed" if missing else None


def build_clients(work: Path, logs: Path) -> tuple[list[Client], dict[str, str]]:
    """Builds every client it can; returns the runnable ones and the skipped ones with reasons."""
    clients, skipped = [], {}

    def add(client: Client, build) -> None:
        reason = client.available()
        if reason is None and build is not None:
            log(f"building {client.name}…")
            if not build():
                reason = f"build failed (see {logs.name}/{client.name}.build.log)"
        if reason:
            skipped[client.name] = reason
            log(f"skip {client.name}: {reason}")
        else:
            clients.append(client)

    # Outside the repository (SwiftPM mis-resolves a package nested in another's tree), and the same
    # directory on every run, so the release build of the clients and their dependencies stays
    # incremental instead of starting from nothing each time.
    swift_dir = Path(env("SWIFT_CLIENTS_DIR", "/tmp/swiftpm-build/HTTP-client-bench"))

    def build_swift() -> bool:
        source = CLIENTS_DIR / "swift"
        for file in source.rglob("*"):
            if file.is_file() and ".build" not in file.parts:
                relative = file.relative_to(source)
                destination = swift_dir / ("Package.swift" if relative.name == "Package.swift.in" else relative)
                text = file.read_text()
                if relative.name == "Package.swift.in":
                    text = text.replace("__AEMIHTTP__", str(REPO))
                # Rewritten only when different: an unchanged file keeps its date, so nothing rebuilds.
                if not destination.exists() or destination.read_text() != text:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_text(text)
        return run(["swift", "build", "-c", "release"], swift_dir, logs / "swift.build.log")

    swift_built = {}

    def swift_once() -> bool:
        if "ok" not in swift_built:
            swift_built["ok"] = build_swift()
        return swift_built["ok"]

    release = swift_dir / ".build" / "release"
    add(Client("aemihttp", ["swift"], [str(release / "aemihttp")]), swift_once)
    add(
        Client("aemihttp-portable", ["swift"], [str(release / "aemihttp")], {"CLIENT_VARIANT": "portable"}),
        swift_once,
    )
    if sys.platform == "darwin":
        add(Client("urlsession", ["swift"], [str(release / "urlsession")]), swift_once)
    add(Client("async-http-client", ["swift"], [str(release / "ahc")]), swift_once)

    go_bin = work / "go-client"
    add(
        Client("go-net-http", ["go"], [str(go_bin)]),
        lambda: run(["go", "build", "-o", str(go_bin), "."], CLIENTS_DIR / "go", logs / "go.build.log"),
    )
    rust_dir = CLIENTS_DIR / "rust"
    add(
        Client("reqwest", ["cargo"], [str(rust_dir / "target" / "release" / "reqwest-bench")]),
        lambda: run(["cargo", "build", "--release"], rust_dir, logs / "reqwest.build.log"),
    )
    node_dir = CLIENTS_DIR / "node"
    add(
        Client("undici", ["node", "npm"], ["node", str(node_dir / "client.mjs")]),
        lambda: run(["npm", "ci", "--no-audit", "--no-fund"], node_dir, logs / "undici.build.log")
        or run(["npm", "install", "--no-audit", "--no-fund"], node_dir, logs / "undici.build.log"),
    )
    add(Client("bun-fetch", ["bun"], ["bun", str(CLIENTS_DIR / "bun" / "client.js")]), None)
    py_dir = CLIENTS_DIR / "python"
    venv = py_dir / ".venv"

    def build_python() -> bool:
        if not (venv / "bin" / "python").exists() and not run(
            [sys.executable, "-m", "venv", str(venv)], log_file=logs / "httpx.build.log"
        ):
            return False
        return run(
            [str(venv / "bin" / "pip"), "install", "-q", "-r", str(py_dir / "requirements.txt")],
            log_file=logs / "httpx.build.log",
        )

    add(Client("httpx", ["python3"], [str(venv / "bin" / "python"), str(py_dir / "client.py")]), build_python)
    curl_bin = work / "curl-client"
    add(
        Client("libcurl", ["cc"], [str(curl_bin)]),
        lambda: run(
            ["cc", "-O2", "-o", str(curl_bin), str(CLIENTS_DIR / "curl" / "client.c"), "-lcurl"],
            log_file=logs / "libcurl.build.log",
        ),
    )
    erl_dir = CLIENTS_DIR / "erlang"
    ebins = str(erl_dir / "_build" / "default" / "lib")
    add(
        Client("gun", ["erl", "rebar3"], ["sh", "-c", f'exec erl -noshell -pa {ebins}/*/ebin -s gun_bench main -extra "$@"', "gun"]),
        lambda: run(["rebar3", "compile"], erl_dir, logs / "gun.build.log"),
    )
    selected = env("CLIENTS", "").split()
    if selected:
        clients = [client for client in clients if client.name in selected]
    return clients, skipped


# ── Server and certificates ──────────────────────────────────────────────────────────────────────


def mint_certificates(work: Path) -> tuple[Path, Path, Path]:
    """A throwaway CA and a localhost leaf with the extensions strict verifiers require."""
    openssl = shutil.which("openssl")
    ca_key, ca, leaf_key, csr, leaf, ext = (work / f for f in ("ca.key", "ca.pem", "leaf.key", "leaf.csr", "leaf.pem", "leaf.ext"))
    curve = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    subprocess.run(
        [openssl, "req", "-x509", *curve, "-keyout", ca_key, "-out", ca, "-days", "2", "-subj", "/CN=Client Bench CA",
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
         "-addext", "subjectKeyIdentifier=hash"],
        check=True, capture_output=True,
    )
    subprocess.run([openssl, "req", "-new", *curve, "-keyout", leaf_key, "-out", csr, "-subj", "/CN=localhost"],
                   check=True, capture_output=True)
    ext.write_text(
        "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
    )
    subprocess.run(
        [openssl, "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial", "-days", "2",
         "-extfile", ext, "-out", leaf],
        check=True, capture_output=True,
    )
    chain = work / "chain.pem"
    chain.write_text(leaf.read_text() + ca.read_text())
    return ca, chain, leaf_key


def stats(reset: bool = False) -> dict:
    query = "?reset=1" if reset else ""
    with urllib.request.urlopen(f"http://127.0.0.1:{PORT_CLEAR}/stats{query}", timeout=5) as response:
        return json.load(response)


def start_server(work: Path, logs: Path, chain: Path, key: Path) -> subprocess.Popen:
    binary = work / "server"
    if not run(["go", "build", "-o", str(binary), "."], HERE / "server", logs / "server.build.log"):
        sys.exit(f"the server did not build: see {logs / 'server.build.log'}")
    server = subprocess.Popen(
        [str(binary), str(PORT_CLEAR), str(PORT_TLS), str(chain), str(key)],
        stdout=open(logs / "server.log", "wb"), stderr=subprocess.STDOUT,
    )
    for _ in range(100):
        try:
            stats(reset=True)
            return server
        except OSError:
            time.sleep(0.1)
    server.kill()
    sys.exit("the server did not come up")


# ── Host state ───────────────────────────────────────────────────────────────────────────────────


def outside_cpu() -> float:
    """CPU used by processes outside this run's tree, as a fraction of all cores."""
    table = subprocess.run(["ps", "-axo", "pid=,ppid=,pcpu="], capture_output=True, text=True).stdout
    parent, cpu = {}, {}
    for line in table.splitlines():
        fields = line.split()
        if len(fields) == 3:
            pid, ppid = int(fields[0]), int(fields[1])
            parent[pid], cpu[pid] = ppid, float(fields[2])

    def ours(pid: int) -> bool:
        seen = set()
        while pid not in seen and pid > 1:
            if pid == os.getpid():
                return True
            seen.add(pid)
            pid = parent.get(pid, 1)
        return False

    total = sum(value for pid, value in cpu.items() if not ours(pid))
    return total / 100 / (os.cpu_count() or 1)


def host_sample() -> dict:
    return {"time": time.time(), "load1": os.getloadavg()[0], "outside_cpu": round(outside_cpu(), 4)}


def grade(start: dict, end: dict) -> str:
    worst = max(start["outside_cpu"], end["outside_cpu"])
    drift = abs(end["outside_cpu"] - start["outside_cpu"])
    return "contended" if worst > CONTENTION_CEILING or drift > CONTENTION_DRIFT else "clean"


# ── Measuring ────────────────────────────────────────────────────────────────────────────────────


def target(protocol: str, path: str, ca: Path) -> tuple[str, str, str]:
    """The URL, the contract's protocol argument and CA argument for `protocol`."""
    if protocol == "h1c":
        return f"http://127.0.0.1:{PORT_CLEAR}{path}", "h1", "-"
    return f"https://localhost:{PORT_TLS}{path}", protocol, str(ca)


def invoke(client: Client, scenario: str, protocol: str, ca: Path, n: int, c: int, path: str) -> tuple[int, dict | None, str]:
    url, proto, ca_arg = target(protocol, path, ca)
    try:
        completed = subprocess.run(
            [*client.command, scenario, url, proto, ca_arg, str(n), str(c)],
            capture_output=True, text=True, timeout=CELL_TIMEOUT_S, env={**os.environ, **client.env},
        )
    except subprocess.TimeoutExpired:
        return 124, None, f"timed out after {CELL_TIMEOUT_S} s"
    if completed.returncode != 0:
        return completed.returncode, None, completed.stderr.strip()[-300:]
    try:
        return 0, json.loads(completed.stdout.strip().splitlines()[-1]), ""
    except (ValueError, IndexError):
        return 1, None, f"unparseable output: {completed.stdout[-200:]!r}"


SERVER_PROTOCOL = {"h1c": "HTTP/1.1", "h1": "HTTP/1.1", "h2": "HTTP/2.0", "h3": "HTTP/3.0"}


def protocol_gate(clients: list[Client], ca: Path) -> dict[tuple[str, str], str]:
    """`ok`, `N/A`, or why a (client, protocol) cell is excluded."""
    verdicts = {}
    for client in clients:
        for protocol in PROTOCOLS:
            stats(reset=True)
            code, result, error = invoke(client, "warm", protocol, ca, 5, 1, "/plaintext")
            seen = stats()
            expected = SERVER_PROTOCOL[protocol]
            if code == 3:
                verdict = "N/A"
            elif code != 0 or result is None:
                verdict = f"failed ({code}): {error}"
            elif result["errors"] or set(seen) - {"tcp_connections"} != {expected}:
                verdict = f"protocol mismatch: server saw {seen}, errors {result['errors']}"
            else:
                verdict = "ok"
            verdicts[(client.name, protocol)] = verdict
            log(f"gate {client.name:<18} {protocol:<4} {verdict}")
    return verdicts


def metrics(scenario: str, result: dict) -> dict:
    """The figures a round contributes for `scenario`."""
    requests = max(1, result["requests"])
    figures = {"errors": result["errors"], "cpu_us_per_request": result["cpu_us"] / requests}
    samples = sorted(result.get("samples_us") or [])
    if samples:
        figures["median_us"] = statistics.median(samples)
        figures["p99_us"] = samples[min(len(samples) - 1, int(len(samples) * 0.99))]
    if scenario == "concurrent":
        figures["requests_per_s"] = requests / (result["elapsed_us"] / 1e6)
    if scenario == "download":
        mib = result["bytes"] / (1 << 20)
        figures["mib_per_s"] = mib / (result["elapsed_us"] / 1e6)
        figures["cpu_ms_per_mib"] = result["cpu_us"] / 1000 / max(mib, 1e-9)
    return figures


def main() -> None:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    results_dir = Path(env("RESULTS_DIR", str(HERE / "results" / f"clients-{stamp}"))).resolve()
    work, logs = results_dir / "work", results_dir / "logs"
    work.mkdir(parents=True, exist_ok=True)
    logs.mkdir(exist_ok=True)
    clients, skipped = build_clients(work, logs)
    ca, chain, key = mint_certificates(work)
    server = start_server(work, logs, chain, key)
    try:
        verdicts = protocol_gate(clients, ca)
        rounds = []
        document = {
            "date": stamp, "host": host_description(), "parameters": parameters(),
            "skipped": skipped, "gate": {f"{k[0]} {k[1]}": v for k, v in verdicts.items()},
            "rounds": rounds,
        }
        for round_index in range(1, ROUNDS + 1):
            start = host_sample()
            cells = []
            for scenario in SCENARIOS:
                path, n, c = SCENARIO_ARGS[scenario]
                for protocol in PROTOCOLS:
                    order = [client for client in clients if verdicts[(client.name, protocol)] == "ok"]
                    random.shuffle(order)
                    for client in order:
                        code, result, error = invoke(client, scenario, protocol, ca, n, c, path)
                        cell = {"client": client.name, "scenario": scenario, "protocol": protocol}
                        if result is None:
                            cell["failure"] = f"({code}) {error}"
                            log(f"round {round_index} {scenario} {protocol} {client.name}: FAILED {error[:120]}")
                        else:
                            cell["raw"] = result
                            cell["metrics"] = metrics(scenario, result)
                        cells.append(cell)
            end = host_sample()
            verdict = grade(start, end)
            rounds.append({"round": round_index, "host_start": start, "host_end": end, "grade": verdict, "cells": cells})
            log(f"round {round_index}: load {start['load1']:.2f} → {end['load1']:.2f}, outside CPU "
                f"{start['outside_cpu']:.3f} → {end['outside_cpu']:.3f} — {verdict}")
            # Saved after every round, so a run stopped early keeps the rounds it finished.
            (results_dir / "results.json").write_text(json.dumps(document, indent=1))
            (results_dir / "SUMMARY.md").write_text(summarize(document, clients))
    finally:
        server.terminate()
        server.wait(timeout=10)
    summary = summarize(document, clients)
    (results_dir / "SUMMARY.md").write_text(summary)
    log(summary)
    log(f"results: {results_dir}")


def host_description() -> dict:
    def sysctl(name: str) -> str:
        return subprocess.run(["sysctl", "-n", name], capture_output=True, text=True).stdout.strip()

    return {"platform": sys.platform, "cpu": sysctl("machdep.cpu.brand_string") or os.uname().machine,
            "cores": os.cpu_count(), "os": " ".join(os.uname()[2:4])}


def parameters() -> dict:
    return {"protocols": PROTOCOLS, "scenarios": SCENARIOS, "rounds": ROUNDS,
            "scenario_args": {k: {"path": v[0], "n": v[1], "c": v[2]} for k, v in SCENARIO_ARGS.items()}}


# ── Summary ──────────────────────────────────────────────────────────────────────────────────────

HEADLINES = {
    "warm": [("median_us", "median µs", 1), ("p99_us", "p99 µs", 1), ("cpu_us_per_request", "CPU µs/req", 1)],
    "concurrent": [("requests_per_s", "req/s", 0), ("cpu_us_per_request", "CPU µs/req", 1)],
    "download": [("mib_per_s", "MiB/s", 0), ("cpu_ms_per_mib", "CPU ms/MiB", 2)],
    "cold": [("median_us", "median µs", 0), ("cpu_us_per_request", "CPU µs/req", 0)],
}


def spread(values: list[float]) -> str:
    """` ±x%`: half the interquartile range across rounds, relative to the median (3+ rounds)."""
    if len(values) < 3:
        return ""
    q1, _, q3 = statistics.quantiles(values, n=4, method="inclusive")
    middle = statistics.median(values)
    return f" ±{(q3 - q1) / 2 / middle * 100:.0f}%" if middle else ""


def summarize(document: dict, clients: list[Client]) -> str:
    rounds = document["rounds"]
    clean = [r for r in rounds if r["grade"] == "clean"]
    used = clean or rounds
    lines = [
        f"# HTTP client benchmark — {document['date']}",
        "",
        f"{document['host']['cpu']}, {document['host']['cores']} cores, {document['host']['os']}. "
        f"{len(rounds)} rounds, {len(clean)} clean; medians below are across "
        f"{'the clean rounds' if clean else 'all rounds (none was clean: treat as indicative)'}, each "
        "followed by ±half its interquartile range across rounds, relative to the median.",
        "",
    ]
    if document["skipped"]:
        lines += ["Skipped: " + "; ".join(f"{k} ({v})" for k, v in document["skipped"].items()) + ".", ""]
    for scenario in SCENARIOS:
        path, n, c = SCENARIO_ARGS[scenario]
        lines += [f"## {scenario} — `{path}`, n={n}" + (f", {c} at a time" if scenario == "concurrent" else ""), ""]
        for key, label, digits in HEADLINES[scenario]:
            lines += [f"**{label}**", "", "| client | " + " | ".join(PROTOCOLS) + " |",
                      "|---|" + "---:|" * len(PROTOCOLS)]
            for client in clients:
                row = []
                for protocol in PROTOCOLS:
                    verdict = document["gate"].get(f"{client.name} {protocol}", "")
                    if verdict != "ok":
                        row.append("N/A" if verdict == "N/A" else "excluded")
                        continue
                    values = [cell["metrics"][key] for r in used for cell in r["cells"]
                              if cell["client"] == client.name and cell["scenario"] == scenario
                              and cell["protocol"] == protocol and "metrics" in cell and key in cell["metrics"]]
                    errors = sum(cell["metrics"]["errors"] for r in used for cell in r["cells"]
                                 if cell["client"] == client.name and cell["scenario"] == scenario
                                 and cell["protocol"] == protocol and "metrics" in cell)
                    text = f"{statistics.median(values):,.{digits}f}{spread(values)}" if values else "failed"
                    row.append(text + (f" ({errors} err)" if errors else ""))
                lines.append(f"| {client.name} | " + " | ".join(row) + " |")
            lines.append("")
    excluded = {k: v for k, v in document["gate"].items() if v not in ("ok", "N/A")}
    if excluded:
        lines += ["## Excluded by the protocol gate", ""] + [f"- {k}: {v}" for k, v in excluded.items()] + [""]
    return "\n".join(lines)


if __name__ == "__main__":
    main()
