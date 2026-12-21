// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// This acceptance driver injects faults before dialing and leaves every healthy
// request on the production transport. It is built only into the test binary.
func TestLiveProviderFailover(t *testing.T) {
	dir := os.Getenv("INTENTLOCK_LIVE_PROVIDER_CASE")
	if dir == "" {
		t.Skip("run validation/provider-failover-live.py")
	}
	var test struct {
		Args        []string `json:"args"`
		Outages     []string `json:"outages"`
		Selected    string   `json:"selected"`
		WantError   string   `json:"want_error"`
		RemoteCalls []string `json:"remote_calls"`
	}
	raw, err := os.ReadFile(filepath.Join(dir, "case.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &test); err != nil {
		t.Fatal(err)
	}
	offline := make(map[string]bool, len(test.Outages))
	for _, provider := range test.Outages {
		offline[provider] = true
	}
	client := handoffHTTP()
	defer client.CloseIdleConnections()
	transport := client.Transport
	var output, audit bytes.Buffer
	var remoteCalls []string
	client.Transport = cloudTransport(func(req *http.Request) (*http.Response, error) {
		var provider string
		host := req.URL.Hostname()
		switch {
		case strings.HasSuffix(host, ".s3.eu-west-2.amazonaws.com"), host == "s3.eu-west-2.amazonaws.com":
			provider = "s3"
		case strings.HasSuffix(host, ".blob.core.windows.net"):
			provider = "azure"
		case strings.HasSuffix(host, ".backblazeb2.com"):
			provider = "b2"
		default:
			return nil, errors.New("unexpected live acceptance endpoint")
		}
		if offline[provider] {
			fmt.Fprintf(&audit, "injected 503 %s\n", provider)
			return &http.Response{
				StatusCode: http.StatusServiceUnavailable, Status: "503 Service Unavailable",
				Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")),
				Request: req,
			}, nil
		}
		call := provider
		if _, retention := req.URL.Query()["retention"]; retention {
			call += ":retention"
		}
		remoteCalls = append(remoteCalls, call)
		response, err := transport.RoundTrip(req)
		if err == nil {
			fmt.Fprintf(&audit, "live %s HTTP %d\n", call, response.StatusCode)
		}
		return response, err
	})
	err = runFailoverWith(context.Background(), client, test.Args, providerTimeout, &output, &audit)
	writeFixture(t, filepath.Join(dir, "failover.log"), audit.Bytes())
	if strings.Join(remoteCalls, ",") != strings.Join(test.RemoteCalls, ",") {
		t.Fatalf("unexpected live calls %v, wanted %v\n%s", remoteCalls, test.RemoteCalls, audit.String())
	}
	switch test.WantError {
	case "":
		if err != nil || !strings.Contains(audit.String(), "handoff "+test.Selected+" verified") || output.Len() == 0 {
			t.Fatalf("verified handoff failed: %v\n%s", err, audit.String())
		}
		writeFixture(t, filepath.Join(dir, "fallback.ils"), output.Bytes())
	case "unavailable":
		if !errors.Is(err, errNoReplica) || output.Len() != 0 {
			t.Fatalf("all-outage boundary failed: %v", err)
		}
	case "copy":
		if !errors.Is(err, errHandoff) || output.Len() != 0 {
			t.Fatalf("unapproved copy boundary failed: %v", err)
		}
	case "approval":
		if !errors.Is(err, errPlan) || output.Len() != 0 {
			t.Fatalf("signature boundary failed: %v", err)
		}
	default:
		t.Fatal("unknown test expectation")
	}
	t.Log(audit.String())
}
