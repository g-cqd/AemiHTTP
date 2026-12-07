// main.go — Go net/http, the Go standard library client, under the client benchmark's contract.
//
//	client <warm|concurrent|download|cold> <url> <h1|h2|h3> <ca.pem> <n> <c>
//
// prints one JSON line: samples_us (per request, or per download), elapsed_us, cpu_us over the
// measured part only, requests, bytes, errors. See Benchmarking/Clients/README.md.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type result struct {
	SamplesUs []int64 `json:"samples_us"`
	ElapsedUs int64   `json:"elapsed_us"`
	CPUUs     int64   `json:"cpu_us"`
	Requests  int64   `json:"requests"`
	Bytes     int64   `json:"bytes"`
	Errors    int64   `json:"errors"`
}

func cpuMicros() int64 {
	var usage syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &usage)
	return usage.Utime.Nano()/1000 + usage.Stime.Nano()/1000
}

func newClient(proto, caPath string) *http.Client {
	transport := &http.Transport{MaxIdleConnsPerHost: 1024, MaxConnsPerHost: 0}
	if caPath != "-" {
		pem, err := os.ReadFile(caPath)
		if err != nil {
			panic(err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		transport.TLSClientConfig = &tls.Config{RootCAs: pool}
	}
	switch proto {
	case "h1":
		transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{} // no h2
	case "h2":
		transport.ForceAttemptHTTP2 = true
	default:
		fmt.Fprintln(os.Stderr, "unsupported protocol", proto)
		os.Exit(3)
	}
	return &http.Client{Transport: transport}
}

// warmups is the contract's unmeasured requests before a sequential scenario: enough for a JIT.
func warmups(scenario string) int {
	if scenario == "download" {
		return 1
	}
	return 100
}

func fetch(client *http.Client, url string) (int64, error) {
	response, err := client.Get(url)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	n, err := io.Copy(io.Discard, response.Body)
	if err == nil && response.StatusCode/100 != 2 {
		err = fmt.Errorf("status %d", response.StatusCode)
	}
	return n, err
}

func main() {
	if len(os.Args) != 7 {
		fmt.Fprintln(os.Stderr, "usage: client <scenario> <url> <proto> <ca.pem> <n> <c>")
		os.Exit(2)
	}
	scenario, url, proto, ca := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	n, _ := strconv.Atoi(os.Args[5])
	c, _ := strconv.Atoi(os.Args[6])
	r := result{SamplesUs: []int64{}} // `[]`, not `null`, when a scenario takes no samples
	switch scenario {
	case "warm", "download":
		client := newClient(proto, ca)
		for i := 0; i < warmups(scenario); i++ {
			_, _ = fetch(client, url)
		}
		cpu, start := cpuMicros(), time.Now()
		for i := 0; i < n; i++ {
			began := time.Now()
			bytes, err := fetch(client, url)
			r.SamplesUs = append(r.SamplesUs, time.Since(began).Microseconds())
			r.Bytes += bytes
			if err != nil {
				r.Errors++
			}
		}
		r.ElapsedUs, r.CPUUs, r.Requests = time.Since(start).Microseconds(), cpuMicros()-cpu, int64(n)
	case "concurrent":
		client := newClient(proto, ca)
		var wg sync.WaitGroup
		for i := 0; i < c; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 4; j++ {
					_, _ = fetch(client, url)
				}
			}()
		}
		wg.Wait()
		var next, errors, bytes int64
		cpu, start := cpuMicros(), time.Now()
		for i := 0; i < c; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for atomic.AddInt64(&next, 1) <= int64(n) {
					b, err := fetch(client, url)
					atomic.AddInt64(&bytes, b)
					if err != nil {
						atomic.AddInt64(&errors, 1)
					}
				}
			}()
		}
		wg.Wait()
		r.ElapsedUs, r.CPUUs, r.Requests = time.Since(start).Microseconds(), cpuMicros()-cpu, int64(n)
		r.Errors, r.Bytes = errors, bytes
	case "cold":
		for i := 0; i < 3; i++ {
			client := newClient(proto, ca)
			_, _ = fetch(client, url)
			client.CloseIdleConnections()
		}
		cpu, start := cpuMicros(), time.Now()
		for i := 0; i < n; i++ {
			began := time.Now()
			client := newClient(proto, ca)
			bytes, err := fetch(client, url)
			client.CloseIdleConnections()
			r.SamplesUs = append(r.SamplesUs, time.Since(began).Microseconds())
			r.Bytes += bytes
			if err != nil {
				r.Errors++
			}
		}
		r.ElapsedUs, r.CPUUs, r.Requests = time.Since(start).Microseconds(), cpuMicros()-cpu, int64(n)
	default:
		fmt.Fprintln(os.Stderr, "unknown scenario", scenario)
		os.Exit(2)
	}
	_ = json.NewEncoder(os.Stdout).Encode(r)
}
