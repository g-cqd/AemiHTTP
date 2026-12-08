// loadgen: closed-loop HTTP load generator. c workers, each with its own connection and one request
// in flight, for a fixed duration. Prints one JSON line: rps, latency percentiles, errors, and the
// generator's own CPU use (so a saturated generator is visible rather than mistaken for the server).
//
//	loadgen -url https://127.0.0.1:8450/ -proto h3 -c 8 -d 5s
package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func cpuMicros() int64 {
	var u syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &u)
	return u.Utime.Nano()/1000 + u.Stime.Nano()/1000
}

func client(proto string) *http.Client {
	tlsConfig := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}
	if proto == "h3" {
		return &http.Client{Transport: &http3.Transport{TLSClientConfig: tlsConfig}}
	}
	return &http.Client{Transport: &http.Transport{
		MaxIdleConnsPerHost: 1, MaxConnsPerHost: 1, DisableCompression: true,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		TLSNextProto:    map[string]func(string, *tls.Conn) http.RoundTripper{},
	}}
}

func main() {
	url := flag.String("url", "", "target URL")
	proto := flag.String("proto", "h1", "h1 or h3")
	conns := flag.Int("c", 8, "connections (one request in flight each)")
	duration := flag.Duration("d", 5*time.Second, "measured duration")
	warmup := flag.Duration("w", time.Second, "warm-up before measuring")
	flag.Parse()

	var measuring atomic.Bool
	var errs atomic.Int64
	var firstErrs sync.Map
	stop := make(chan struct{})
	lat := make([][]int64, *conns)
	var wg sync.WaitGroup
	for i := 0; i < *conns; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := client(*proto)
			for {
				select {
				case <-stop:
					return
				default:
				}
				t0 := time.Now()
				resp, err := c.Get(*url)
				if err == nil {
					_, err = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
				if !measuring.Load() {
					continue
				}
				if err != nil || resp.StatusCode != 200 {
					errs.Add(1)
					msg := ""
					if err != nil {
						msg = err.Error()
					} else {
						msg = fmt.Sprintf("status %d", resp.StatusCode)
					}
					if len(msg) > 160 {
						msg = msg[:160]
					}
					firstErrs.LoadOrStore(msg, true)
					continue
				}
				lat[i] = append(lat[i], time.Since(t0).Microseconds())
			}
		}(i)
	}
	time.Sleep(*warmup)
	cpu0, t0 := cpuMicros(), time.Now()
	measuring.Store(true)
	time.Sleep(*duration)
	measuring.Store(false)
	elapsed, cpu := time.Since(t0), cpuMicros()-cpu0
	close(stop)
	wg.Wait()

	var all []int64
	for _, l := range lat {
		all = append(all, l...)
	}
	sort.Slice(all, func(a, b int) bool { return all[a] < all[b] })
	pct := func(p float64) int64 {
		if len(all) == 0 {
			return 0
		}
		return all[int(p*float64(len(all)-1))]
	}
	out := map[string]any{
		"proto": *proto, "conns": *conns, "requests": len(all), "errors": errs.Load(),
		"rps":    float64(len(all)) / elapsed.Seconds(),
		"p50_us": pct(0.50), "p99_us": pct(0.99), "p999_us": pct(0.999),
		"generator_cpu_pct": 100 * float64(cpu) / float64(elapsed.Microseconds()),
	}
	var kinds []string
	firstErrs.Range(func(k, _ any) bool { kinds = append(kinds, k.(string)); return len(kinds) < 5 })
	out["error_kinds"] = kinds
	b, _ := json.Marshal(out)
	fmt.Fprintln(os.Stdout, string(b))
}
