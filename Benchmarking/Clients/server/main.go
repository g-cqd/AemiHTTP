// main.go — the neutral server the client benchmark measures every client against.
//
// Go's net/http, which none of the clients under test is built on, serving the same three routes on
// cleartext HTTP/1.1, on TLS with ALPN (HTTP/1.1 and HTTP/2), and on QUIC (HTTP/3, quic-go):
//
//	GET  /plaintext   13 bytes, the per-request floor
//	GET  /bytes/<n>   n bytes from one preallocated buffer, for throughput
//	POST /echo        the request body back
//	GET  /stats       requests per protocol, and TCP connections accepted, since the last ?reset=1
//
// Every request but /stats is counted under the protocol that carried it, so the runner can prove a
// client spoke the protocol it was asked for: a client that silently falls back (HTTP/3 to HTTP/2,
// HTTP/2 to HTTP/1.1) is caught instead of measured under the wrong label.
//
// Usage: server <cleartext-port> <tls-port> <cert.pem> <key.pem>; HTTP/3 listens on the TLS port, UDP.
package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/quic-go/quic-go/http3"
)

const maxBytes = 256 << 20

func main() {
	if len(os.Args) != 5 {
		log.Fatal("usage: server <cleartext-port> <tls-port> <cert.pem> <key.pem>")
	}
	block := make([]byte, maxBytes)
	for i := range block {
		block[i] = byte('a' + i%26)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/plaintext", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "Hello, World!")
	})
	mux.HandleFunc("/bytes/", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/bytes/"))
		if err != nil || n < 0 || n > maxBytes {
			http.Error(w, "bad size", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(n))
		_, _ = w.Write(block[:n])
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(body)
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "OK\n") })

	var mu sync.Mutex
	counts := map[string]int{}
	// TCP connections the server saw open: a client that reconnects instead of reusing shows here.
	countConnections := func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			mu.Lock()
			counts["tcp_connections"]++
			mu.Unlock()
		}
	}
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(counts)
		if r.URL.Query().Get("reset") == "1" {
			counts = map[string]int{}
		}
	})
	counted := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/stats" {
			mu.Lock()
			counts[r.Proto]++
			mu.Unlock()
		}
		mux.ServeHTTP(w, r)
	})

	certificate, err := tls.LoadX509KeyPair(os.Args[3], os.Args[4])
	if err != nil {
		log.Fatal(err)
	}
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
	go func() {
		clear := &http.Server{Addr: "127.0.0.1:" + os.Args[1], Handler: counted, ConnState: countConnections}
		log.Fatal(clear.ListenAndServe())
	}()
	go func() {
		h3 := &http3.Server{
			Addr:      "127.0.0.1:" + os.Args[2],
			Handler:   counted,
			TLSConfig: http3.ConfigureTLSConfig(tlsConfig.Clone()),
		}
		log.Fatal(h3.ListenAndServe())
	}()
	// TLS with ALPN h2 and http/1.1; net/http negotiates HTTP/2 itself.
	server := &http.Server{
		Addr:      "127.0.0.1:" + os.Args[2],
		Handler:   counted,
		TLSConfig: tlsConfig,
		ConnState: countConnections,
	}
	log.Fatal(server.ListenAndServeTLS("", ""))
}
