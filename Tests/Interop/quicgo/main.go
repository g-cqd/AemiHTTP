// Command quicgo is the quic-go peer of AemiHTTP's QUIC interop tests.
//
//	quicgo client -url https://127.0.0.1:PORT/ -ca CERT.pem -n 20
//
// performs n HTTP/3 GETs with quic-go and prints one JSON line: how many succeeded, the errors,
// the protocol and the TLS key-exchange group of the last response.
//
//	quicgo server
//
// serves HTTP/3 on an ephemeral loopback port with a fresh self-signed certificate. It prints
// "PORT <n>" and "CERT <base64 DER>" lines, then serves until its standard input closes. Every
// response body is "interop".
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: quicgo client|server [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "client":
		client(os.Args[2:])
	case "server":
		server()
	case "diff":
		diff()
	default:
		fmt.Fprintln(os.Stderr, "unknown mode", os.Args[1])
		os.Exit(2)
	}
}

type report struct {
	OK     int      `json:"ok"`
	Errors []string `json:"errors"`
	Proto  string   `json:"proto"`
	Group  string   `json:"group"`
	Body   string   `json:"body"`
}

func client(args []string) {
	flags := flag.NewFlagSet("client", flag.ExitOnError)
	url := flags.String("url", "", "target URL")
	caPath := flags.String("ca", "", "PEM certificate to trust")
	count := flags.Int("n", 1, "requests")
	_ = flags.Parse(args)

	pool := x509.NewCertPool()
	pem, err := os.ReadFile(*caPath)
	if err != nil || !pool.AppendCertsFromPEM(pem) {
		fmt.Fprintln(os.Stderr, "cannot load", *caPath, err)
		os.Exit(2)
	}
	transport := &http3.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}}
	defer transport.Close()
	httpClient := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	out := report{Errors: []string{}}
	for i := 0; i < *count; i++ {
		resp, err := httpClient.Get(*url)
		if err != nil {
			out.Errors = append(out.Errors, err.Error())
			continue
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			out.Errors = append(out.Errors, fmt.Sprintf("status %d: %v", resp.StatusCode, err))
			continue
		}
		out.OK++
		out.Proto = resp.Proto
		out.Body = string(body)
		if resp.TLS != nil {
			out.Group = resp.TLS.CurveID.String()
		}
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
}

func server() {
	certificate, der, err := selfSigned()
	if err != nil {
		fmt.Fprintln(os.Stderr, "certificate:", err)
		os.Exit(2)
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen:", err)
		os.Exit(2)
	}
	h3 := &http3.Server{
		TLSConfig:  http3.ConfigureTLSConfig(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}}),
		QUICConfig: &quic.Config{},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("interop"))
		}),
	}
	go func() { _ = h3.Serve(udp) }()
	fmt.Printf("PORT %d\n", udp.LocalAddr().(*net.UDPAddr).Port)
	fmt.Printf("CERT %s\n", base64.StdEncoding.EncodeToString(der))
	// Serve until the test closes standard input.
	_, _ = io.Copy(io.Discard, bufio.NewReader(os.Stdin))
	_ = h3.Close()
}

// selfSigned makes a P-256 certificate for localhost and 127.0.0.1, valid for an hour.
func selfSigned() (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, der, nil
}
