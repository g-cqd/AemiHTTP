#!/usr/bin/env bash
# plateau.sh <url> <h1|h3> <total-connections> [seconds]
#
# Splits the connections over 1, 2, 4 and 8 loadgen processes and prints the total for each. A
# server-bound number stops rising as processes are added; while it still rises, the generator was
# the limit. Start the server first. Builds loadgen on first use (needs Go).
set -euo pipefail
url=$1; proto=$2; total=$3; seconds=${4:-5}
here=$(cd "$(dirname "$0")" && pwd)
bin="$here/.bin/loadgen"
[ -x "$bin" ] || (cd "$here" && mkdir -p .bin && go build -o "$bin" .)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
for procs in 1 2 4 8; do
  per=$(( total / procs ))
  [ "$per" -ge 1 ] || break
  pids=()
  for i in $(seq 1 "$procs"); do
    "$bin" -url "$url" -proto "$proto" -c "$per" -d "${seconds}s" -w 500ms > "$out/$procs.$i" &
    pids+=($!)
  done
  wait "${pids[@]}"
  python3 - "$out" "$procs" "$per" <<'PY'
import glob, json, sys
out, procs, per = sys.argv[1:]
runs = [json.load(open(f)) for f in glob.glob(f"{out}/{procs}.*")]
rps = sum(r["rps"] for r in runs)
errors = sum(r["errors"] for r in runs)
p99 = max(r["p99_us"] for r in runs)
gen = sum(r["generator_cpu_pct"] for r in runs)
print(f"{procs} x c{per}: {rps:9.0f} req/s  errors {errors}  worst p99 {p99} us  generators {gen:4.0f}% CPU")
PY
done
