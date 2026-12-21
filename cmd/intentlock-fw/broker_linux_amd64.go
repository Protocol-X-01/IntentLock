// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const maxBody = 1 << 20

// One request. No DNS, ambient credentials, proxy, redirect handling or caller headers.
func fetch(ctx context.Context, r rule, roots *x509.CertPool) ([]byte, error) {
	if roots == nil || !public(r.ip) {
		return nil, errors.New("destination_denied")
	}
	target := net.JoinHostPort(r.host, "443")
	dial := &net.Dialer{Timeout: 4 * time.Second, KeepAlive: -1}
	var used atomic.Bool
	transport := &http.Transport{
		DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10,
		ResponseHeaderTimeout: 5 * time.Second, TLSHandshakeTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != target || !used.CompareAndSwap(false, true) {
				return nil, errors.New("unexpected_dial")
			}
			family := "tcp4"
			if r.ip.Is6() {
				family = "tcp6"
			}
			return dial.DialContext(ctx, family, net.JoinHostPort(r.ip.String(), "443"))
		},
		TLSClientConfig: &tls.Config{
			RootCAs: roots, ServerName: r.host, MinVersion: tls.VersionTLS12,
			VerifyConnection: func(s tls.ConnectionState) error {
				if r.spki != "-" && hash(s.PeerCertificates[0].RawSubjectPublicKeyInfo) != r.spki {
					return errors.New("pin_mismatch")
				}
				return nil
			},
		},
	}
	defer transport.CloseIdleConnections()
	req, e := http.NewRequestWithContext(ctx, "GET", "https://"+r.host+r.path, nil)
	if e != nil || req.URL.Host != r.host || req.URL.RequestURI() != r.path {
		return nil, errors.New("invalid_request")
	}
	req.Header.Set("User-Agent", "IntentLock/1")
	req.Header.Set("Accept", "text/plain, text/html, application/json, text/markdown")
	req.Header.Set("Accept-Encoding", "identity")
	resp, e := transport.RoundTrip(req)
	if e != nil {
		if ctx.Err() != nil {
			return nil, errors.New("cancelled_or_expired")
		}
		return nil, errors.New("transport_or_tls_denied")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, errors.New("status_" + strconv.Itoa(resp.StatusCode))
	}
	if resp.ContentLength > maxBody || len(resp.Header.Values("Content-Encoding")) != 0 || len(resp.Header.Values("Content-Type")) != 1 {
		return nil, errors.New("response_headers_denied")
	}
	kind, p, e := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if e != nil || p["charset"] != "" && !strings.EqualFold(p["charset"], "utf-8") {
		return nil, errors.New("encoding_denied")
	}
	switch kind {
	case "text/plain", "text/html", "text/markdown", "application/json":
	default:
		return nil, errors.New("type_denied")
	}
	data, e := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if e != nil || len(data) > maxBody || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("body_denied")
	}
	return data, nil
}
