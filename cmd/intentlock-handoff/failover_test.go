// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func planFixture(data []byte, now time.Time) handoffPlan {
	return handoffPlan{
		Schema: planSchema, SHA256: fmt.Sprintf("%x", sha256.Sum256(data)),
		RetainThrough: now.Add(time.Hour).UTC().Format(time.RFC3339),
		ExpiresAt:     now.Add(30 * time.Minute).UTC().Format(time.RFC3339),
		Replicas: []replica{
			{Provider: "s3", Location: "eu-west-2", Bucket: "fixture-s3-bucket", Owner: "123456789012", Version: "s3-approved"},
			{Provider: "azure", Location: "fixturestorage", Bucket: "fixture-container", Version: "2026-12-21T15:00:00.1234567Z"},
			{Provider: "b2", Location: "us-east-005", Bucket: "fixture-b2-bucket", Version: "b2-approved"},
		},
	}
}

func signFixture(t *testing.T, raw []byte) approval {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return approval{key: public, signature: ed25519.Sign(private, raw)}
}

func planJSON(t *testing.T, plan handoffPlan) []byte {
	t.Helper()
	raw, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func writeFixture(t *testing.T, path string, payload []byte) string {
	t.Helper()
	if err := os.WriteFile(path, payload, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func planArgs(t *testing.T, plan handoffPlan) []string {
	t.Helper()
	inside := t.TempDir()
	raw := planJSON(t, plan)
	var keys, sigs []string
	for _, role := range []string{"publisher", "verifier"} {
		a := signFixture(t, raw)
		der, err := x509.MarshalPKIXPublicKey(a.key)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, writeFixture(t, filepath.Join(inside, role+".pem"),
			pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
		sigs = append(sigs, writeFixture(t, filepath.Join(inside, role+".sig"), a.signature))
	}
	return []string{plan.SHA256, plan.RetainThrough, writeFixture(t, filepath.Join(inside, "plan.json"), raw),
		keys[0], keys[1], sigs[0], sigs[1]}
}

func TestFailoverPlanRequiresIndependentApproval(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	deadline := now.Add(time.Hour)
	plan := planFixture([]byte("snapshot"), now)
	raw := planJSON(t, plan)
	pub, ver := signFixture(t, raw), signFixture(t, raw)
	if _, err := verifyPlan(raw, pub, ver, plan.SHA256, deadline, now); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name     string
		raw      []byte
		pub, ver approval
		digest   string
		deadline time.Time
	}{
		{"same key", raw, pub, pub, plan.SHA256, deadline},
		{"unapproved signature", raw, pub, signFixture(t, []byte("other plan")), plan.SHA256, deadline},
		{"changed bytes", append(append([]byte(nil), raw...), '\n'), pub, ver, plan.SHA256, deadline},
		{"wrong caller pin", raw, pub, ver, strings.Repeat("a", 64), deadline},
		{"short horizon", raw, pub, ver, plan.SHA256, deadline.Add(time.Second)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := verifyPlan(test.raw, test.pub, test.ver, test.digest, test.deadline, now); !errors.Is(err, errPlan) {
				t.Fatalf("invalid approval passed: %v", err)
			}
		})
	}
	for _, test := range []struct {
		name   string
		change func(*handoffPlan)
	}{
		{"expired", func(p *handoffPlan) { p.ExpiresAt = now.Format(time.RFC3339) }},
		{"expires after retention", func(p *handoffPlan) { p.ExpiresAt = now.Add(2 * time.Hour).Format(time.RFC3339) }},
		{"missing replica", func(p *handoffPlan) { p.Replicas = p.Replicas[:2] }},
		{"repeated provider", func(p *handoffPlan) { p.Replicas[1] = p.Replicas[0] }},
		{"unpinned", func(p *handoffPlan) { p.Replicas[2].Version = "null" }},
		{"wrong S3 owner format", func(p *handoffPlan) { p.Replicas[0].Owner = "other-owner" }},
		{"arbitrary endpoint", func(p *handoffPlan) { p.Replicas[1].Location = "https://example.invalid/" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := planFixture([]byte("snapshot"), now)
			test.change(&invalid)
			raw := planJSON(t, invalid)
			if _, err := verifyPlan(raw, signFixture(t, raw), signFixture(t, raw), plan.SHA256, deadline, now); !errors.Is(err, errPlan) {
				t.Fatalf("invalid plan passed: %v", err)
			}
		})
	}
	for _, raw := range [][]byte{
		bytes.Replace(raw, []byte(`"provider": "s3"`), []byte(`"provider": "unknown", "provider": "s3"`), 1),
		bytes.Replace(raw, []byte(`"provider": "s3"`), []byte(`"extra": true, "provider": "s3"`), 1),
	} {
		if _, err := verifyPlan(raw, signFixture(t, raw), signFixture(t, raw), plan.SHA256, deadline, now); !errors.Is(err, errPlan) {
			t.Fatalf("ambiguous plan passed: %v", err)
		}
	}
}

type providerTrace struct {
	mu    sync.Mutex
	calls []string
}

func (trace *providerTrace) add(request string) {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	trace.calls = append(trace.calls, request)
}

func (trace *providerTrace) read() []string {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	return slices.Clone(trace.calls)
}

func loopbackProviders(t *testing.T, plan handoffPlan, archive []byte, faults map[string]string) (*http.Client, *providerTrace) {
	t.Helper()
	for _, key := range []string{"INTENTLOCK_HANDOFF_ACCESS_KEY_ID", "INTENTLOCK_HANDOFF_SECRET_ACCESS_KEY",
		"INTENTLOCK_HANDOFF_SESSION_TOKEN", "INTENTLOCK_AZURE_STORAGE_TOKEN", "INTENTLOCK_B2_KEY_ID", "INTENTLOCK_B2_APPLICATION_KEY"} {
		t.Setenv(key, "fixture")
	}
	hosts := make(map[string]replica, 3)
	for _, r := range plan.Replicas {
		switch r.Provider {
		case "s3":
			hosts[r.Bucket+".s3."+r.Location+".amazonaws.com"] = r
		case "azure":
			hosts[r.Location+".blob.core.windows.net"] = r
		case "b2":
			hosts["s3."+r.Location+".backblazeb2.com"] = r
		}
	}
	until, err := time.Parse(time.RFC3339, plan.RetainThrough)
	if err != nil {
		t.Fatal(err)
	}
	trace := new(providerTrace)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r, ok := hosts[req.Host]
		if !ok {
			t.Errorf("unexpected provider host %s", req.Host)
			http.Error(w, "host", http.StatusBadRequest)
			return
		}
		query := req.URL.Query()
		_, retention := query["retention"]
		call := r.Provider
		if retention {
			call += ":retention"
		}
		trace.add(call)
		key := "/" + snapshotKey(handoff{id: plan.SHA256})
		queryKey := "versionId"
		if r.Provider != "s3" {
			key = "/" + r.Bucket + key
		}
		if r.Provider == "azure" {
			queryKey = "versionid"
		}
		if req.Method != http.MethodGet || req.URL.Path != key || !slices.Equal(query[queryKey], []string{r.Version}) ||
			r.Provider == "s3" && req.Header.Get("x-amz-expected-bucket-owner") != r.Owner {
			t.Errorf("request was not scoped to approved %s version", r.Provider)
			http.Error(w, "scope", http.StatusBadRequest)
			return
		}
		fault := faults[call]
		switch fault {
		case "unavailable":
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		case "timeout":
			<-req.Context().Done()
			return
		case "denied":
			http.Error(w, "denied", http.StatusForbidden)
			return
		case "missing":
			http.NotFound(w, req)
			return
		case "missing-pinned":
			if r.Provider == "azure" {
				w.Header().Set("x-ms-error-code", "BlobNotFound")
				w.WriteHeader(http.StatusNotFound)
			} else {
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, "<Error><Code>NoSuchVersion</Code><Message>Version missing</Message></Error>")
			}
			return
		case "redirect":
			http.Redirect(w, req, "https://example.invalid/", http.StatusFound)
			return
		}
		horizon := until
		if fault == "short" {
			horizon = horizon.Add(-time.Minute)
		}
		mode := "COMPLIANCE"
		if fault == "weak" {
			mode = "GOVERNANCE"
		}
		if retention {
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprintf(w, "<Retention><Mode>%s</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>", mode, horizon.Format(time.RFC3339))
			return
		}
		version := r.Version
		if fault == "version" {
			version = "unapproved"
		}
		switch r.Provider {
		case "azure":
			mode := "Locked"
			if fault == "weak" {
				mode = "Unlocked"
			}
			w.Header().Set("x-ms-version-id", version)
			w.Header().Set("x-ms-immutability-policy-mode", mode)
			w.Header().Set("x-ms-immutability-policy-until-date", horizon.Format(http.TimeFormat))
		case "s3", "b2":
			w.Header().Set("x-amz-version-id", version)
			w.Header().Set("x-amz-object-lock-mode", mode)
			w.Header().Set("x-amz-object-lock-retain-until-date", horizon.Format(time.RFC3339))
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(archive)))
		if fault == "body-timeout" {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-req.Context().Done()
			return
		}
		if fault == "digest" {
			bad := slices.Clone(archive)
			bad[0] ^= 1
			_, _ = w.Write(bad)
			return
		}
		_, _ = w.Write(archive)
	}))
	t.Cleanup(server.Close)
	address, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := server.Client()
	tr := client.Transport
	client.Transport = cloudTransport(func(req *http.Request) (*http.Response, error) {
		if _, ok := hosts[req.URL.Host]; !ok {
			return nil, errors.New("unexpected external request")
		}
		loopback := req.Clone(req.Context())
		loopback.Host = req.URL.Host
		loopback.URL.Host = address.Host
		return tr.RoundTrip(loopback)
	})
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client, trace
}

func TestFailoverProviderMatrix(t *testing.T) {
	data := []byte("fixture archive")
	for _, test := range []struct {
		name     string
		order    []int
		faults   map[string]string
		calls    []string
		selected string
		fail     error
	}{
		{"preferred healthy", []int{0, 1, 2}, nil, []string{"s3"}, "s3", nil},
		{"S3 outage", []int{0, 1, 2}, map[string]string{"s3": "unavailable"}, []string{"s3", "azure"}, "azure", nil},
		{"S3 body timeout", []int{0, 1, 2}, map[string]string{"s3": "body-timeout"}, []string{"s3", "azure"}, "azure", nil},
		{"Azure timeout", []int{1, 2, 0}, map[string]string{"azure": "timeout"}, []string{"azure", "b2", "b2:retention"}, "b2", nil},
		{"B2 retention outage", []int{2, 0, 1}, map[string]string{"b2:retention": "unavailable"}, []string{"b2", "b2:retention", "s3"}, "s3", nil},
		{"all unavailable", []int{0, 1, 2}, map[string]string{"s3": "unavailable", "azure": "unavailable", "b2": "unavailable"}, []string{"s3", "azure", "b2"}, "", errNoReplica},
		{"changed fallback bytes", []int{0, 1, 2}, map[string]string{"s3": "unavailable", "azure": "digest"}, []string{"s3", "azure"}, "", errHandoff},
		{"unapproved fallback version", []int{0, 1, 2}, map[string]string{"s3": "unavailable", "azure": "version"}, []string{"s3", "azure"}, "", errHandoff},
		{"fallback lock too short", []int{0, 1, 2}, map[string]string{"s3": "unavailable", "azure": "short"}, []string{"s3", "azure"}, "", errHandoff},
		{"B2 governance fallback", []int{0, 1, 2}, map[string]string{"s3": "unavailable", "azure": "unavailable", "b2:retention": "weak"}, []string{"s3", "azure", "b2", "b2:retention"}, "", errHandoff},
		{"permissions denied", []int{0, 1, 2}, map[string]string{"s3": "denied"}, []string{"s3"}, "", errHandoff},
		{"redirect blocked", []int{0, 1, 2}, map[string]string{"s3": "redirect"}, []string{"s3"}, "", errHandoff},
		{"pinned copy missing", []int{0, 1, 2}, map[string]string{"s3": "unavailable", "azure": "missing"}, []string{"s3", "azure"}, "", errHandoff},
	} {
		t.Run(test.name, func(t *testing.T) {
			plan := planFixture(data, time.Now())
			original := slices.Clone(plan.Replicas)
			for i, n := range test.order {
				plan.Replicas[i] = original[n]
			}
			client, trace := loopbackProviders(t, plan, data, test.faults)
			var output, audit bytes.Buffer
			err := runFailoverWith(context.Background(), client, planArgs(t, plan), time.Second, &output, &audit)
			if !errors.Is(err, test.fail) || !slices.Equal(trace.read(), test.calls) {
				t.Fatalf("error %v; requests %v; audit %s", err, trace.read(), audit.String())
			}
			if test.fail == nil {
				if !bytes.Equal(output.Bytes(), data) || !strings.Contains(audit.String(), "handoff "+test.selected+" verified") {
					t.Fatal("approved copy was not emitted")
				}
			} else if output.Len() != 0 {
				t.Fatal("failed handoff emitted bytes")
			}
		})
	}
}

func TestInvalidFailoverPlanMakesNoRequests(t *testing.T) {
	data := []byte("fixture archive")
	plan := planFixture(data, time.Now())
	client, trace := loopbackProviders(t, plan, data, nil)
	args := planArgs(t, plan)
	args[6] = args[5]
	var output bytes.Buffer
	err := runFailoverWith(context.Background(), client, args, time.Second, &output, &output)
	if !errors.Is(err, errPlan) || output.Len() != 0 || len(trace.read()) != 0 {
		t.Fatal("invalid approval reached a provider or emitted output")
	}
}

func TestFailoverStopsWhenOverallDeadlineExpires(t *testing.T) {
	data := []byte("fixture archive")
	plan := planFixture(data, time.Now())
	client, trace := loopbackProviders(t, plan, data, map[string]string{"s3": "timeout"})
	args := planArgs(t, plan)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	var output, audit bytes.Buffer
	err := runFailoverWith(ctx, client, args, 5*time.Second, &output, &audit)
	if err == nil || output.Len() != 0 || !slices.Equal(trace.read(), []string{"s3"}) {
		t.Fatalf("overall timeout allowed another provider or output: %v, %v", err, trace.read())
	}
}

func TestFailoverCodexFixture(t *testing.T) {
	directory := os.Getenv("INTENTLOCK_FAILOVER_FIXTURE_DIR")
	if directory == "" {
		t.Skip("run validation/failover-intake-live.py to exercise live Codex")
	}
	digest := os.Getenv("INTENTLOCK_FAILOVER_FIXTURE_SHA")
	data, err := os.ReadFile(filepath.Join(directory, "staged", digest+".ils"))
	if err != nil {
		t.Fatal(err)
	}
	plan := planFixture(data, time.Now())
	if plan.SHA256 != digest {
		t.Fatal("fixture digest changed")
	}
	client, trace := loopbackProviders(t, plan, data, map[string]string{"s3": "unavailable", "azure": "unavailable"})
	var output, audit bytes.Buffer
	if err := runFailoverWith(context.Background(), client, planArgs(t, plan), time.Second, &output, &audit); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(trace.read(), []string{"s3", "azure", "b2", "b2:retention"}) || !bytes.Equal(output.Bytes(), data) {
		t.Fatal("healthy B2 replica was not selected during the outage")
	}
	writeFixture(t, filepath.Join(directory, "failover.log"), audit.Bytes())
	writeFixture(t, filepath.Join(directory, "fallback.ils"), output.Bytes())
	runLiveCodexFixture(t, directory, digest)
	t.Logf("%s", audit.Bytes())
}

func runLiveCodexFixture(t *testing.T, directory, digest string) {
	t.Helper()
	script, err := filepath.Abs("../../validation/failover-intake-live.py")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", script, directory, "--consume", digest)
	// Filter operator credentials; the local transport uses fixtures only.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"),
		"XDG_RUNTIME_DIR=" + os.Getenv("XDG_RUNTIME_DIR"), "DBUS_SESSION_BUS_ADDRESS=" + os.Getenv("DBUS_SESSION_BUS_ADDRESS")}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("live Codex acceptance failed: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
