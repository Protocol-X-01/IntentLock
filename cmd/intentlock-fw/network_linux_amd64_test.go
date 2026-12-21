// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// This suite runs only under make network-test in an isolated, loopback-only namespace.
func TestNetwork(t *testing.T) {
	if os.Getenv("INTENTLOCK_NET_TEST") != "loopback-only" {
		t.Skip("run make network-test")
	}
	interfaces, e := net.Interfaces()
	must(t, e)
	if len(interfaces) != 1 || interfaces[0].Flags&net.FlagLoopback == 0 {
		t.Fatal("unsafe network topology")
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, e)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(71), DNSNames: []string{"docs.example.com"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	must(t, e)
	cert, e := x509.ParseCertificate(der)
	must(t, e)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	pin := hash(cert.RawSubjectPublicKeyInfo)
	var requests, violations atomic.Int32
	srv := &http.Server{ErrorLog: log.New(io.Discard, "", 0), TLSConfig: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != "GET" || r.Host != "docs.example.com" || r.TLS.ServerName != r.Host || r.URL.RawQuery != "" || r.ContentLength != 0 || r.UserAgent() != "IntentLock/1" || r.Header.Get("Accept-Encoding") != "identity" {
			violations.Add(1)
		}
		for k := range r.Header {
			switch k {
			case "Accept", "User-Agent", "Accept-Encoding", "Connection":
			default:
				violations.Add(1)
			}
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		switch r.URL.Path {
		case "/manual":
			w.Header().Set("Set-Cookie", "sid=private")
			io.WriteString(w, "hello")
		case "/redirect":
			http.Redirect(w, r, "https://docs.example.com/manual", 302)
		case "/private":
			http.Redirect(w, r, "https://127.0.0.1/", 307)
		case "/meta":
			http.Redirect(w, r, "http://169.254.169.254/", 301)
		case "/binary":
			w.Header().Set("Content-Type", "application/octet-stream")
		case "/invalid":
			w.Write([]byte{255})
		case "/nul":
			w.Write([]byte{0})
		case "/gzip":
			w.Header().Set("Content-Encoding", "gzip")
		case "/duplicate":
			w.Header().Add("Content-Type", "text/html")
		case "/charset":
			w.Header().Set("Content-Type", "text/html; charset=windows-1252")
		case "/headers":
			w.Header().Set("X-Pad", strings.Repeat("a", 65536))
		case "/short":
			w.Header().Set("Content-Length", "50")
			io.WriteString(w, "partial")
		case "/large":
			w.(http.Flusher).Flush()
			io.WriteString(w, strings.Repeat("x", maxBody+1))
		case "/limit":
			io.WriteString(w, strings.Repeat("x", maxBody))
		case "/slow":
			<-r.Context().Done()
		default:
			w.WriteHeader(403)
		}
	})}
	defer srv.Close()
	for _, ip := range []string{"93.184.216.34", "2606:4700:4700::1111"} {
		listener, e := net.Listen("tcp", net.JoinHostPort(ip, "443"))
		must(t, e)
		go srv.ServeTLS(listener, "", "")
	}
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("SSL_CERT_FILE", "/missing")
	t.Setenv("HTTP_COOKIE", "secret")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rules, e := parsePolicy([]byte(header + sample))
	must(t, e)
	base := rules["docs"]
	for _, path := range strings.Fields("manual redirect private meta binary invalid nul gzip duplicate charset headers short large limit forbidden slow") {
		t.Run(path, func(t *testing.T) {
			r := base
			r.spki = pin
			r.path = "/" + path
			c := ctx
			if path == "slow" {
				var stop context.CancelFunc
				c, stop = context.WithTimeout(ctx, 250*time.Millisecond)
				defer stop()
			}
			before := requests.Load()
			b, err := fetch(c, r, roots)
			if requests.Load() != before+1 {
				t.Fatal("unexpected request count", err)
			}
			switch path {
			case "manual":
				if err != nil || string(b) != "hello" {
					t.Fatal(err)
				}
			case "limit":
				if err != nil || len(b) != maxBody {
					t.Fatal(err)
				}
			default:
				if err == nil || len(b) != 0 {
					t.Fatal("released invalid response")
				}
			}
		})
	}
	before := requests.Load()
	for _, what := range []string{"hostname", "ca", "pin", "private"} {
		r, p := base, roots
		switch what {
		case "hostname":
			r.host = "wrong.example.com"
		case "ca":
			p = x509.NewCertPool()
		case "pin":
			r.spki = strings.Repeat("0", 64)
		case "private":
			r.ip = netip.MustParseAddr("127.0.0.1")
		}
		if _, err := fetch(ctx, r, p); err == nil {
			t.Fatal("accepted", what)
		}
	}
	if requests.Load() != before {
		t.Fatal("HTTP sent before certificate checks")
	}
	v6 := base
	v6.ip = netip.MustParseAddr("2606:4700:4700::1111")
	if b, e := fetch(ctx, v6, roots); e != nil || string(b) != "hello" {
		t.Fatal("IPv6", e)
	}
	p := policyFile(t)
	var audit bytes.Buffer
	before = requests.Load()
	if _, e = execute(ctx, []string{"fetch", p, "docs"}, &event{}, broken{}, roots); e == nil || requests.Load() != before {
		t.Fatal("audit failure permitted network")
	}
	if _, e = execute(ctx, []string{"fetch", p, "unknown"}, &event{}, &audit, roots); e == nil || requests.Load() != before {
		t.Fatal("unapproved rule")
	}
	workerFile := filepathForProbe(t)
	b, e := execute(ctx, []string{"run", p, "docs", workerFile}, &event{}, &audit, roots)
	must(t, e)
	var result result
	must(t, json.Unmarshal(b, &result))
	if result.Text != "isolated:5" || result.Trust != "untrusted" || requests.Load() != before+1 {
		t.Fatal("handoff mismatch")
	}
	if strings.Contains(audit.String(), "hello") || !strings.Contains(audit.String(), "authorize_single_get") {
		t.Fatal("audit contents")
	}
	must(t, os.WriteFile(p, []byte(header), 0600))
	if _, e = execute(ctx, []string{"fetch", p, "docs"}, &event{}, &audit, roots); e == nil || requests.Load() != before+1 {
		t.Fatal("stale grant")
	}
	if violations.Load() != 0 {
		t.Fatal("unexpected request data")
	}
	t.Logf("%d HTTPS requests received inside isolated namespace", requests.Load())
}
func filepathForProbe(t *testing.T) string {
	src, e := os.ReadFile("bin/probe")
	must(t, e)
	d := t.TempDir()
	must(t, os.Chmod(d, 0700))
	p := fmt.Sprintf("%s/probe", d)
	must(t, os.WriteFile(p, src, 0500))
	return p
}
