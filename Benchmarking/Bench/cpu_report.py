#!/usr/bin/env python3
"""Join run.sh's _samples.tsv and cpu.tsv into a Markdown summary of median throughput,
latency percentiles, server CPU microseconds per request, and active CPU cores.

Usage: cpu_report.py RESULTS_DIR [RATE]
"""
import csv
import json
import os
import statistics
import sys

results_dir = sys.argv[1]
rate = float(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2] else None
duration = None
try:
    with open(os.path.join(results_dir, "results.json"), encoding="utf-8") as fh:
        meta = json.load(fh)
    val = meta.get("duration") or meta.get("config", {}).get("duration")
    if val:
        duration = float(str(val).rstrip("s"))
except Exception:
    pass


def load_tsv(name):
    with open(os.path.join(results_dir, name), encoding="utf-8") as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


samples = {
    (r["round"], r["subject"], r["mode"], r["scenkey"]): r
    for r in load_tsv("_samples.tsv")
    if r["status"] == "ok"
}
cells = {}
for row in load_tsv("cpu.tsv"):
    key = (row["round"], row["subject"], row["mode"], row["scenkey"])
    sample = samples.get(key)
    if not sample:
        continue
    responses = float(row["responses"])
    cpu_secs = float(row["cpu1"]) - float(row["cpu0"])
    cells.setdefault(key[1:], []).append(
        dict(
            rps=float(sample["rps"]),
            p50=float(sample["p50"]),
            p99=float(sample["p99"]),
            p999=float(sample["p999"]),
            us=cpu_secs / responses * 1e6 if responses else float("nan"),
            cores=cpu_secs / duration if duration else float("nan"),
        )
    )

order = ["_plaintext", "_json", "_payload", "_hello_world", "_echo"]
scenarios = sorted(
    {k[2] for k in cells},
    key=lambda s: order.index(s) if s in order else 99,
)

print(f"duration={duration}s rate={rate or 'closed-loop'} (medians over rounds; server process-tree CPU)\n")
for sc in scenarios:
    print(f"### {sc}\n")
    print("| server | mode | n | req/s | p50 ms | p99 ms | p99.9 ms | CPU µs/req | cores |")
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|")
    rows = [(k, v) for k, v in cells.items() if k[2] == sc]
    rows.sort(key=lambda kv: statistics.median(x["us"] for x in kv[1]))
    for (subj, mode, _), xs in rows:
        rps = statistics.median(x["rps"] for x in xs)
        flag = " ⚠" if rate and rps < 0.97 * rate else ""
        print(
            f"| {subj} | {mode} | {len(xs)} | {rps:,.0f}{flag} | "
            f"{statistics.median(x['p50'] for x in xs):.3f} | "
            f"{statistics.median(x['p99'] for x in xs):.3f} | "
            f"{statistics.median(x['p999'] for x in xs):.3f} | "
            f"{statistics.median(x['us'] for x in xs):.1f} | "
            f"{statistics.median(x['cores'] for x in xs):.2f} |"
        )
    print()
