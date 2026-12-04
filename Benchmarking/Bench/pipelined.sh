#!/usr/bin/env bash
#
# pipelined.sh — uncapped HTTP/1.1 pipelined (c=64, p=16) comparative benchmark.
#
# Breaks macOS's ~100k/s single-packet loopback ceiling by pipelining 16 requests per TCP write
# (TechEmpower /plaintext style) and reports uncapped throughput (req/s) + server process-tree
# CPU µs/req across every installed peer on all available cores.
#
# Usage:
#   ./Benchmarking/Bench/pipelined.sh [OUTPUT_MD]
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT_MD="${1:-}"
CONNS="${CONNS:-64}"
PIPE="${PIPE:-16}"
DURATION="${DURATION:-3s}"
WARMUP="${WARMUP:-1s}"
PORT="${PORT:-8095}"
WORK="${WORK:-$(mktemp -d "${TMPDIR:-/tmp}/aemi-pipebench.XXXXXX")}"
trap 'rm -rf "$WORK"' EXIT

swift build -c release --package-path "$REPO_ROOT" --product httpd-example \
    --scratch-path "$WORK/swift-build" >/dev/null 2>&1
OURS_BIN="$WORK/swift-build/release/httpd-example"

cat >"$WORK/pipebench.go" <<'GO'
package main

import (
	"bytes"
	"flag"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8095", "")
	path := flag.String("path", "/plaintext", "")
	method := flag.String("method", "GET", "")
	body := flag.String("body", "", "")
	conns := flag.Int("c", 64, "")
	pipe := flag.Int("p", 16, "")
	dur := flag.Duration("d", 3*time.Second, "")
	flag.Parse()

	var one string
	if *method == "POST" {
		one = fmt.Sprintf("POST %s HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: identity\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", *path, len(*body), *body)
	} else {
		one = fmt.Sprintf("GET %s HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: identity\r\n\r\n", *path)
	}
	batch := bytes.Repeat([]byte(one), *pipe)
	marker := []byte("HTTP/1.1 200")

	var count atomic.Int64
	stop := time.Now().Add(*dur)
	var wg sync.WaitGroup
	for i := 0; i < *conns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := net.Dial("tcp", *addr)
			if err != nil {
				return
			}
			defer conn.Close()
			buf := make([]byte, 128*1024)
			for time.Now().Before(stop) {
				if _, err := conn.Write(batch); err != nil {
					return
				}
				got := 0
				for got < *pipe {
					n, err := conn.Read(buf)
					if err != nil {
						return
					}
					got += bytes.Count(buf[:n], marker)
				}
				count.Add(int64(got))
			}
		}()
	}
	t0 := time.Now()
	wg.Wait()
	elapsed := time.Since(t0).Seconds()
	n := count.Load()
	fmt.Printf("%.0f\n", float64(n)/elapsed)
}
GO
go build -o "$WORK/pipebench" "$WORK/pipebench.go"

GO_BIN=""
if command -v go >/dev/null 2>&1; then
    (cd "$SCRIPT_DIR/go" && go build -o "$WORK/go-bench" .) >/dev/null 2>&1 && GO_BIN="$WORK/go-bench"
fi
RUST_BIN=""
if command -v cargo >/dev/null 2>&1; then
    (cd "$SCRIPT_DIR/rust" && cargo build --release) >/dev/null 2>&1 && RUST_BIN="$SCRIPT_DIR/rust/target/release/rust-bench"
fi

BACKBONE="posixEpoll"
if [ "$(uname -s)" = "Darwin" ]; then
    BACKBONE="posixKqueue"
fi
CORES="$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo '?')"
DUR_SECS="${DURATION%s}"

tree_cpu() {
    ps -A -o pid=,ppid=,time= 2>/dev/null | awk -v root="$1" '
        function secs(t, d, n, i, s) {
            d=0; if (index(t,"-")) { split(t,dp,"-"); d=dp[1]; t=dp[2] }
            n=split(t,hp,":"); s=0; for(i=1;i<=n;i++) s=s*60+hp[i]; return d*86400+s
        }
        { pid[NR]=$1; ppid[NR]=$2; cpu[NR]=secs($3) }
        END {
            inset[root]=1; ch=1
            while(ch){ ch=0; for(i=1;i<=NR;i++) if(!(pid[i] in inset)&&(ppid[i] in inset)){ inset[pid[i]]=1; ch=1 } }
            tot=0; for(i=1;i<=NR;i++) if(pid[i] in inset) tot+=cpu[i]; printf "%.2f\n", tot
        }'
}

run_one() {
    local name="$1" supports_echo="$2"; shift 2
    "$@" >/dev/null 2>&1 &
    local pid=$!
    local ready=0
    for _ in $(seq 1 60); do
        if curl -sf -o /dev/null "http://127.0.0.1:$PORT/health"; then ready=1; break; fi
        sleep 0.1
    done
    if [ "$ready" -eq 0 ]; then
        kill "$pid" 2>/dev/null || true
        return
    fi
    local line="| $name"
    for route in /plaintext /json /payload /hello/world; do
        "$WORK/pipebench" -addr "127.0.0.1:$PORT" -path "$route" -c "$CONNS" -p "$PIPE" -d "$WARMUP" >/dev/null 2>&1
        local c0 rps c1 cell
        c0="$(tree_cpu "$pid")"
        rps="$("$WORK/pipebench" -addr "127.0.0.1:$PORT" -path "$route" -c "$CONNS" -p "$PIPE" -d "$DURATION")"
        c1="$(tree_cpu "$pid")"
        cell="$(awk -v a="$c0" -v b="$c1" -v r="$rps" -v d="$DUR_SECS" 'BEGIN{printf "%.0fk (%.1f µs)", r/1000, (r>0)?(b-a)/(r*d)*1e6:0}')"
        line="$line | $cell"
    done
    if [ "$supports_echo" = "yes" ]; then
        "$WORK/pipebench" -addr "127.0.0.1:$PORT" -path /echo -method POST -body '{"hello":"world"}' -c "$CONNS" -p "$PIPE" -d "$WARMUP" >/dev/null 2>&1
        local c0 rps c1 cell
        c0="$(tree_cpu "$pid")"
        rps="$("$WORK/pipebench" -addr "127.0.0.1:$PORT" -path /echo -method POST -body '{"hello":"world"}' -c "$CONNS" -p "$PIPE" -d "$DURATION")"
        c1="$(tree_cpu "$pid")"
        cell="$(awk -v a="$c0" -v b="$c1" -v r="$rps" -v d="$DUR_SECS" 'BEGIN{printf "%.0fk (%.1f µs)", r/1000, (r>0)?(b-a)/(r*d)*1e6:0}')"
        line="$line | $cell |"
    else
        line="$line | N/A |"
    fi
    echo "$line"
    kill -TERM "$pid" 2>/dev/null || true
    sleep 0.2
    wait "$pid" 2>/dev/null || true
}

{
    echo "## Uncapped HTTP/1.1 Pipelined Comparison (\`-c $CONNS -p $PIPE\`, $DURATION/route, $(uname -s) $(uname -m), $CORES logical cores)"
    echo
    echo "| Server | /plaintext | /json | /payload (1 KiB) | /hello/world | POST /echo |"
    echo "|---|---:|---:|---:|---:|---:|"
    run_one "**AemiHTTP (floor)**" yes env HTTPD_QUIET=1 HTTPD_PROFILE=floor "$OURS_BIN" "$PORT" "$BACKBONE"
    run_one "**AemiHTTP (full middleware)**" yes env HTTPD_QUIET=1 HTTPD_PROFILE=full "$OURS_BIN" "$PORT" "$BACKBONE"
    [ -n "$RUST_BIN" ] && run_one "hyper (Rust)" yes "$RUST_BIN" "$PORT"
    [ -n "$GO_BIN" ] && run_one "Go \`net/http\`" yes "$GO_BIN" "$PORT"
    if command -v bun >/dev/null 2>&1; then
        run_one "Bun" yes bun run "$SCRIPT_DIR/bun/server.js" "$PORT"
    fi
    if command -v nginx >/dev/null 2>&1; then
        PAYLOAD="$(python3 -c 'print("from-scratch swift http server. "*32)')"
        sed -e "s/8081/$PORT/" -e "s|__PAYLOAD__|$PAYLOAD|" -e "s|/tmp/http-bench-nginx.pid|$WORK/nginx.pid|" \
            "$SCRIPT_DIR/servers/nginx.conf" >"$WORK/nginx.conf"
        run_one "nginx" no nginx -c "$WORK/nginx.conf" -g 'daemon off;'
    fi
    if command -v caddy >/dev/null 2>&1; then
        PAYLOAD="$(python3 -c 'print("from-scratch swift http server. "*32)')"
        sed -e "s/:8082/:$PORT/" -e "s|__PAYLOAD__|$PAYLOAD|" \
            "$SCRIPT_DIR/servers/Caddyfile" >"$WORK/Caddyfile"
        run_one "Caddy" no caddy run --config "$WORK/Caddyfile" --adapter caddyfile
    fi
} | if [ -n "$OUT_MD" ]; then tee "$OUT_MD"; else cat; fi
