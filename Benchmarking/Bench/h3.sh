#!/usr/bin/env bash
#
# h3.sh — HTTP/3 servers under one HTTP/3 load generator.
#
# run.sh's discipline, over QUIC: `oha` built with its `http3` feature (into .tools/, built on first
# use and pinned), every subject serving `/plaintext` over TLS 1.3 + QUIC, a parity check before any
# number (the body over HTTP/2, then 20 requests that must all be 2xx over HTTP/3), a fresh shuffled
# order each round, server CPU per request, and lib/host.sh's external-contention gate per round.
#
# Subjects, each skipped with the reason when it cannot serve HTTP/3 here:
#   ours      httpd-example with `tls`, Network.framework backbone (its QUIC is Network.framework's, macOS)
#   portable  the same binary with HTTPD_QUIC=portable: HTTP/3 on the portable QUIC stack (macOS here;
#             the TCP side still uses the Network.framework backbone)
#   caddy  Caddy with `protocols h1 h2 h3`
#   go     quic-go's http3 server (Benchmarking/Clients/server)
#   nginx  when built with http_v3_module (Homebrew's is; a distribution's may not be)
#
# Usage: ./h3.sh   Env: SERVERS ("ours portable caddy go nginx"), ROUNDS (3), DURATION (10s), WARMUP (2s),
#        CONNECTIONS (64), RESULTS_DIR, LOAD_DRIFT_MAX, LOAD_CEILING_PER_CPU (as run.sh).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
# shellcheck source=lib/host.sh
source "$SCRIPT_DIR/lib/host.sh"

SERVERS="${SERVERS:-ours portable caddy go nginx}"
ROUNDS="${ROUNDS:-3}"
DURATION="${DURATION:-10s}"
WARMUP="${WARMUP:-2s}"
CONNECTIONS="${CONNECTIONS:-64}"
LOAD_DRIFT_MAX="${LOAD_DRIFT_MAX:-0.25}"
LOAD_CEILING_PER_CPU="${LOAD_CEILING_PER_CPU:-0.5}"
RESULTS_DIR="${RESULTS_DIR:-$SCRIPT_DIR/results/h3-$(date +%Y%m%d-%H%M%S)}"
SCRATCH="${SCRATCH:-/tmp/swiftpm-build/HTTP-battletest}"
OHA_VERSION="1.17.0"
OHA3="$SCRIPT_DIR/.tools/bin/oha"
PORT_OURS=8443; PORT_CADDY=8444; PORT_GO=8445; PORT_GO_CLEAR=8446; PORT_NGINX=8447; PORT_PORTABLE=8448
EXPECTED_BODY="Hello, World!"
mkdir -p "$RESULTS_DIR"

for tool in curl jq openssl; do
    command -v "$tool" >/dev/null || { echo "error: $tool is required" >&2; exit 1; }
done
if [ ! -x "$OHA3" ] || ! "$OHA3" --version 2>/dev/null | grep -q "$OHA_VERSION"; then
    command -v cargo >/dev/null || { echo "error: cargo is required to build oha with http3" >&2; exit 1; }
    echo "building oha $OHA_VERSION with http3 (once)…"
    cargo install oha --version "$OHA_VERSION" --features http3 --locked --root "$SCRIPT_DIR/.tools" \
        >"$RESULTS_DIR/oha.build.log" 2>&1 || { echo "error: see oha.build.log" >&2; exit 1; }
fi

# A throwaway P-256 identity for the subjects that take PEM; oha runs --insecure, so trust is moot.
CERT="$RESULTS_DIR/cert.pem"; KEY="$RESULTS_DIR/key.pem"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$KEY" -out "$CERT" \
    -days 2 -subj /CN=localhost -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -addext "extendedKeyUsage=serverAuth" 2>/dev/null

SUBJECTS=()
add_subject() { SUBJECTS+=("$1"); }
skip() { echo "skip $1 ($2)"; printf '%s\t%s\n' "$1" "$2" >>"$RESULTS_DIR/_skipped.tsv"; }

for kind in $SERVERS; do
    case "$kind" in
        ours)
            if [ "$(uname)" != Darwin ]; then skip ours "its QUIC transport is Network.framework's"; continue; fi
            echo "building httpd-example (release)…"
            swift build -c release --package-path "$REPO_ROOT" --scratch-path "$SCRATCH" \
                --product httpd-example >"$RESULTS_DIR/ours.build.log" 2>&1 \
                || { skip ours "build failed"; continue; }
            OURS_BIN="$SCRATCH/release/httpd-example"; add_subject ours ;;
        portable)
            if [ "$(uname)" != Darwin ]; then skip portable "its TCP side uses the Network.framework backbone"; continue; fi
            if [ -z "${OURS_BIN:-}" ]; then
                echo "building httpd-example (release)…"
                swift build -c release --scratch-path "$SCRATCH" --package-path "$REPO_ROOT" \
                    --product httpd-example >"$RESULTS_DIR/portable.build.log" 2>&1 \
                    || { skip portable "build failed"; continue; }
                OURS_BIN="$SCRATCH/release/httpd-example"
            fi
            add_subject portable ;;
        caddy)
            command -v caddy >/dev/null || { skip caddy "not installed"; continue; }
            cat >"$RESULTS_DIR/Caddyfile" <<EOF
{
	admin off
	auto_https off
	persist_config off
	servers {
		protocols h1 h2 h3
	}
}
:$PORT_CADDY {
	tls $CERT $KEY
	respond /plaintext "$EXPECTED_BODY" 200
}
EOF
            add_subject caddy ;;
        go)
            command -v go >/dev/null || { skip go "Go not installed"; continue; }
            ( cd "$REPO_ROOT/Benchmarking/Clients/server" && go build -o "$RESULTS_DIR/go-h3" . ) \
                >"$RESULTS_DIR/go.build.log" 2>&1 || { skip go "build failed"; continue; }
            add_subject go ;;
        nginx)
            command -v nginx >/dev/null || { skip nginx "not installed"; continue; }
            nginx -V 2>&1 | grep -q http_v3_module || { skip nginx "built without http_v3_module"; continue; }
            sed "s#__CERT__#$CERT#; s#__KEY__#$KEY#; s#__PORT__#$PORT_NGINX#g; s#__DIR__#$RESULTS_DIR#g" \
                >"$RESULTS_DIR/nginx.conf" <<'EOF'
worker_processes auto;
pid __DIR__/nginx.pid;
error_log __DIR__/nginx.error.log;
events { worker_connections 16384; }
http {
    access_log off;
    server {
        listen 127.0.0.1:__PORT__ ssl;
        listen 127.0.0.1:__PORT__ quic reuseport;
        http2 on;
        ssl_certificate __CERT__;
        ssl_certificate_key __KEY__;
        ssl_protocols TLSv1.3;
        location = /plaintext { default_type "text/plain; charset=utf-8"; return 200 "Hello, World!"; }
    }
}
EOF
            add_subject nginx ;;
        *) skip "$kind" "unknown subject" ;;
    esac
done
[ "${#SUBJECTS[@]}" -gt 0 ] || { echo "error: no subject can serve HTTP/3 here" >&2; exit 1; }

port_of() {
    case "$1" in ours) echo "$PORT_OURS" ;; portable) echo "$PORT_PORTABLE" ;; caddy) echo "$PORT_CADDY" ;; go) echo "$PORT_GO" ;; nginx) echo "$PORT_NGINX" ;; esac
}

SERVER_PID=""
start_subject() {
    local log="$RESULTS_DIR/$1.server.log"
    case "$1" in
        ours)
            env HTTPD_MAX_CONN=1000000 HTTPD_QUIET=1 HTTPD_PROFILE=floor HTTPD_QUIC=network \
                "$OURS_BIN" "$PORT_OURS" networkFramework tls >"$log" 2>&1 & SERVER_PID=$! ;;
        portable)
            env HTTPD_MAX_CONN=1000000 HTTPD_QUIET=1 HTTPD_PROFILE=floor HTTPD_QUIC=portable \
                "$OURS_BIN" "$PORT_PORTABLE" networkFramework tls >"$log" 2>&1 & SERVER_PID=$! ;;
        caddy)
            mkdir -p "$RESULTS_DIR/caddy-home"
            env HOME="$RESULTS_DIR/caddy-home" XDG_DATA_HOME="$RESULTS_DIR/caddy-home" \
                caddy run --config "$RESULTS_DIR/Caddyfile" --adapter caddyfile >"$log" 2>&1 & SERVER_PID=$! ;;
        go) "$RESULTS_DIR/go-h3" "$PORT_GO_CLEAR" "$PORT_GO" "$CERT" "$KEY" >"$log" 2>&1 & SERVER_PID=$! ;;
        nginx) nginx -c "$RESULTS_DIR/nginx.conf" -g "daemon off;" >"$log" 2>&1 & SERVER_PID=$! ;;
    esac
    local url
    url="https://127.0.0.1:$(port_of "$1")/plaintext"
    for _ in $(seq 1 150); do
        curl -sk --max-time 1 "$url" >/dev/null 2>&1 && return 0
        sleep 0.1
    done
    return 1
}

stop_subject() {
    [ -n "$SERVER_PID" ] || return 0
    pkill -TERM -P "$SERVER_PID" 2>/dev/null || true
    kill -TERM "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
}
trap stop_subject EXIT

cpu_seconds() {
    ps -A -o pid=,ppid=,time= 2>/dev/null | awk -v root="$1" '
        function secs(t,    d, n, i, s, dp, hp) {
            d = 0
            if (index(t, "-")) { split(t, dp, "-"); d = dp[1]; t = dp[2] }
            n = split(t, hp, ":"); s = 0
            for (i = 1; i <= n; i++) s = s * 60 + hp[i]
            return d * 86400 + s
        }
        { pid[NR] = $1; ppid[NR] = $2; cpu[NR] = secs($3) }
        END {
            inset[root] = 1; changed = 1
            while (changed) {
                changed = 0
                for (i = 1; i <= NR; i++) if (!(pid[i] in inset) && (ppid[i] in inset)) { inset[pid[i]] = 1; changed = 1 }
            }
            for (i = 1; i <= NR; i++) if (pid[i] in inset) total += cpu[i]
            printf "%.2f", total
        }'
}

# ── Parity: the same body over HTTP/2, and 20 requests all 2xx over HTTP/3, or the subject is out ──
echo "── parity gate ──"
ADMITTED=()
for subject in "${SUBJECTS[@]}"; do
    if ! start_subject "$subject"; then
        stop_subject; skip "$subject" "never became ready"; continue
    fi
    url="https://127.0.0.1:$(port_of "$subject")/plaintext"
    body="$(curl -sk --http2 "$url")"
    probe="$("$OHA3" -n 20 -c 1 --http-version 3 --insecure --no-tui --output-format json "$url" 2>/dev/null || true)"
    ok="$(printf '%s' "$probe" | jq -r '[.statusCodeDistribution | to_entries[]? | select(.key|startswith("2")) | .value] | add // 0' 2>/dev/null || echo 0)"
    stop_subject
    if [ "$body" != "$EXPECTED_BODY" ]; then skip "$subject" "body differs: '$body'"; continue; fi
    if [ "$ok" != "20" ]; then skip "$subject" "HTTP/3 probe: $ok/20 2xx"; continue; fi
    echo "parity $subject: ok"
    ADMITTED+=("$subject")
done
[ "${#ADMITTED[@]}" -gt 0 ] || { echo "error: no subject passed the parity gate" >&2; exit 1; }

# ── Rounds ──
SAMPLES="$RESULTS_DIR/_samples.tsv"; ROUNDS_TSV="$RESULTS_DIR/_rounds.tsv"
printf 'round\tsubject\trps\tp50_ms\tp99_ms\tcpu_s\trequests\tstatus\n' >"$SAMPLES"
printf 'round\tload_start\tload_end\text_start\text_end\tverdict\torder\n' >"$ROUNDS_TSV"
NCPU="$(host_ncpu)"; BASELINE_LOAD="$(host_load1)"
for round in $(seq 1 "$ROUNDS"); do
    order=()
    while IFS= read -r line; do order+=("$line"); done \
        < <(printf '%s\n' "${ADMITTED[@]}" | awk 'BEGIN { srand() } { print rand() "\t" $0 }' | sort -n | cut -f2-)
    load_start="$(host_load1)"; ext_start="$(host_external_cpu $$)"
    for subject in "${order[@]}"; do
        url="https://127.0.0.1:$(port_of "$subject")/plaintext"
        json="$RESULTS_DIR/oha__${subject}_r$round.json"
        common=(-c "$CONNECTIONS" --http-version 3 --insecure --no-tui)
        if ! start_subject "$subject"; then
            stop_subject; printf '%s\t%s\t0\t0\t0\t0\t0\tfailed\n' "$round" "$subject" >>"$SAMPLES"; continue
        fi
        "$OHA3" -z "$WARMUP" "${common[@]}" "$url" >/dev/null 2>&1 || true
        cpu0="$(cpu_seconds "$SERVER_PID")"
        rc=0; "$OHA3" -z "$DURATION" "${common[@]}" --output-format json "$url" >"$json" 2>/dev/null || rc=$?
        cpu1="$(cpu_seconds "$SERVER_PID")"
        stop_subject
        total="$(jq -r '[.statusCodeDistribution[]?] | add // 0' "$json" 2>/dev/null || echo 0)"
        twoxx="$(jq -r '[.statusCodeDistribution | to_entries[]? | select(.key|startswith("2")) | .value] | add // 0' "$json" 2>/dev/null || echo 0)"
        if [ "$rc" -ne 0 ] || [ "${total:-0}" = 0 ] || awk "BEGIN{exit !($twoxx < 0.99 * $total)}"; then
            printf '%s\t%s\t0\t0\t0\t0\t%s\tfailed\n' "$round" "$subject" "${total:-0}" >>"$SAMPLES"; continue
        fi
        jq -r --arg r "$round" --arg s "$subject" --arg cpu "$(awk "BEGIN{print $cpu1 - $cpu0}")" --arg n "$total" \
            '[$r, $s, (.summary.requestsPerSec | tostring), ((.latencyPercentiles.p50 // 0) * 1000 | tostring),
              ((.latencyPercentiles.p99 // 0) * 1000 | tostring), $cpu, $n, "ok"] | @tsv' "$json" >>"$SAMPLES"
    done
    load_end="$(host_load1)"; ext_end="$(host_external_cpu $$)"
    verdict="$(host_round_verdict "$BASELINE_LOAD" "$ext_start" "$ext_end" "$LOAD_DRIFT_MAX" "$NCPU" "$LOAD_CEILING_PER_CPU")"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$round" "$load_start" "$load_end" "$ext_start" "$ext_end" "$verdict" \
        "${order[*]}" >>"$ROUNDS_TSV"
    echo "round $round: load $load_start → $load_end, external $ext_start → $ext_end — $verdict"
done

# ── Summary: medians across clean rounds (all rounds, marked, when none was clean) ──
python3 - "$SAMPLES" "$ROUNDS_TSV" "$DURATION" "$CONNECTIONS" >"$RESULTS_DIR/SUMMARY.md" <<'PY'
import csv, statistics, sys
samples, rounds, duration, connections = sys.argv[1:5]
grades = {r["round"]: r["verdict"] for r in csv.DictReader(open(rounds), delimiter="\t")}
clean = {k for k, v in grades.items() if v == "clean"}
rows = [r for r in csv.DictReader(open(samples), delimiter="\t") if r["status"] == "ok"]
used = [r for r in rows if r["round"] in clean] or rows
print(f"# HTTP/3 servers — {len(grades)} rounds, {len(clean)} clean, {duration} at {connections} connections\n")
if not clean:
    print("No round was clean: the medians are indicative only.\n")
print("Each median is followed by ±half its interquartile range across rounds, relative to the median.\n")
def cell(values, digits):
    middle = statistics.median(values)
    text = f"{middle:,.{digits}f}"
    if len(values) >= 3 and middle:
        q1, _, q3 = statistics.quantiles(values, n=4, method="inclusive")
        text += f" ±{(q3 - q1) / 2 / middle * 100:.0f}%"
    return text
print("| server | req/s | p50 ms | p99 ms | server CPU µs/req |\n|---|---:|---:|---:|---:|")
for subject in sorted({r["subject"] for r in used}):
    mine = [r for r in used if r["subject"] == subject]
    col = lambda k: [float(r[k]) for r in mine]
    cpu = [float(r["cpu_s"]) * 1e6 / max(1, int(r["requests"])) for r in mine]
    print(f"| {subject} | {cell(col('rps'), 0)} | {cell(col('p50_ms'), 3)} | {cell(col('p99_ms'), 3)} | {cell(cpu, 1)} |")
PY
cat "$RESULTS_DIR/SUMMARY.md"
echo "results: $RESULTS_DIR"
