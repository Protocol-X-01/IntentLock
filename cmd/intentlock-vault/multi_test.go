// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

const azHost = "vaultfixture.blob.core.windows.net"
const b2Host = "s3.us-west-004.backblazeb2.com"

type providers struct {
	*mockAWS
	az, b2 map[string]mockObject
	calls  map[string]int
}

func (m *providers) serveAll(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.calls[r.Host]++
	switch r.Host {
	case azHost:
		defer m.mu.Unlock()
		m.azure(w, r)
	case b2Host:
		defer m.mu.Unlock()
		m.backblaze(w, r)
	default:
		m.mu.Unlock()
		m.serve(w, r)
	}
}
func (m *providers) azure(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || r.Header.Get("Authorization") != "Bearer synthetic-azure" || r.Header.Get("x-ms-version") != "2023-11-03" || !strings.HasPrefix(r.URL.Path, "/records/intentlock/v1/ops/") {
		m.t.Error("azure request scope or credential mismatch")
	}
	o, ok := m.az[r.URL.Path]
	switch r.Method {
	case "PUT":
		if r.Header.Get("If-None-Match") != "*" || r.Header.Get("x-ms-immutability-policy-mode") != "locked" || r.Header.Get("x-ms-blob-type") != "BlockBlob" {
			m.t.Error("azure unsafe create")
		}
		if ok {
			w.WriteHeader(412)
			return
		}
		b, e := io.ReadAll(r.Body)
		if e != nil || !strings.Contains(r.URL.Path, hash(b)) {
			m.t.Error("azure body")
		}
		until := r.Header.Get("x-ms-immutability-policy-until-date")
		if _, e := http.ParseTime(until); e != nil {
			m.t.Error("azure retention date")
		}
		id := fmt.Sprintf("2026-12-20T00:00:00.%07dZ", len(m.az)+1)
		m.az[r.URL.Path] = mockObject{b: b, version: id, until: until}
		if m.fault != "azure-put-version" {
			w.Header().Set("x-ms-version-id", id)
		}
		w.WriteHeader(201)
	case "GET":
		if !ok {
			w.WriteHeader(404)
			return
		}
		if r.URL.Query().Get("versionid") != o.version && m.fault != "recover" {
			m.t.Error("azure request unpinned")
		}
		mode := "Locked"
		switch m.fault {
		case "azure-outage":
			w.WriteHeader(503)
			return
		case "azure-redirect":
			http.Redirect(w, r, "https://other.invalid/", 302)
			return
		case "azure-short":
			o.until = time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat)
		case "azure-unlocked":
			mode = "unlocked"
		case "azure-ambiguous":
			w.Header().Add("x-ms-immutability-policy-mode", "unlocked")
		case "azure-corrupt":
			o.b = append(bytes.Clone(o.b), '!')
		case "azure-wrong-version":
			o.version = "2000-01-01T00:00:00Z"
		case "azure-missing-id":
			o.version = ""
		case "azure-missing-date":
			o.until = ""
		case "azure-too-large":
			o.b = make([]byte, maxWire+1)
		}
		w.Header().Add("x-ms-immutability-policy-mode", mode)
		w.Header().Set("x-ms-version-id", o.version)
		w.Header().Set("x-ms-immutability-policy-until-date", o.until)
		w.Write(o.b)
	default:
		m.t.Error("unexpected Azure method")
		w.WriteHeader(400)
	}
}
func (m *providers) backblaze(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=b2-fixture/") || !strings.HasPrefix(r.URL.Path, "/b2-store/intentlock/v1/ops/") {
		m.t.Error("B2 request scope or credential mismatch")
	}
	o, ok := m.b2[r.URL.Path]
	switch r.Method {
	case "PUT":
		if ok {
			m.t.Error("unnecessary duplicate upload")
		}
		if r.Header.Get("x-amz-object-lock-mode") != "COMPLIANCE" {
			m.t.Error("B2 lock absent")
		}
		until := r.Header.Get("x-amz-object-lock-retain-until-date")
		if _, e := time.Parse(time.RFC3339, until); e != nil {
			m.t.Error("B2 date")
		}
		b, e := io.ReadAll(r.Body)
		if e != nil || !strings.Contains(r.URL.Path, hash(b)) {
			m.t.Error("B2 body")
		}
		id := fmt.Sprintf("4_z_file-%d", len(m.b2)+1)
		m.b2[r.URL.Path] = mockObject{b: b, version: id, until: until}
		if m.fault != "b2-put-version" {
			w.Header().Set("x-amz-version-id", id)
		}
	case "GET":
		if m.fault == "b2-denied" {
			w.WriteHeader(403)
			return
		}
		if !ok || m.fault == "b2-missing" {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(404)
			io.WriteString(w, `<Error><Code>NoSuchKey</Code></Error>`)
			return
		}
		if r.URL.Query().Has("retention") {
			if r.URL.Query().Get("versionId") != o.version {
				m.t.Error("B2 lock check not version pinned")
			}
			mode := "COMPLIANCE"
			switch m.fault {
			case "b2-lock-outage":
				w.WriteHeader(503)
				return
			case "b2-short":
				o.until = "2001-01-01T00:00:00Z"
			case "b2-governance":
				mode = "GOVERNANCE"
			case "b2-empty":
				io.WriteString(w, `<Retention/>`)
				return
			}
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprintf(w, `<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>%s</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>`, mode, o.until)
			return
		}
		if r.URL.Query().Get("versionId") != o.version && m.fault != "recover" {
			m.t.Error("B2 request unpinned")
		}
		switch m.fault {
		case "b2-corrupt":
			o.b = append(bytes.Clone(o.b), '!')
		case "b2-version":
			o.version = "wrong"
		}
		w.Header().Set("x-amz-version-id", o.version)
		w.Write(o.b)
	default:
		m.t.Error("unexpected B2 method")
		w.WriteHeader(400)
	}
}
func testMulti(t *testing.T) (*multi, *providers) {
	t.Helper()
	m := &providers{&mockAWS{t: t, objects: make(map[string]mockObject)}, make(map[string]mockObject), make(map[string]mockObject), make(map[string]int)}
	ts := httptest.NewTLSServer(http.HandlerFunc(m.serveAll))
	t.Cleanup(ts.Close)
	target, e := url.Parse(ts.URL)
	must(t, e)
	tr := ts.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = nil
	t.Cleanup(tr.CloseIdleConnections)
	client := vaultHTTP()
	client.Transport = loopback{target, tr}
	cfg := aws.Config{Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider("fixture", "fixture", "fixture"), RetryMaxAttempts: 1, HTTPClient: client}
	primary := &cloud{s3.NewFromConfig(cfg), dynamodb.NewFromConfig(cfg), "vault-data", owner, table, "ops"}
	az := azureBlob{client, "https://" + azHost + "/records/intentlock/v1/ops/", "synthetic-azure"}
	b2 := b2Store{b2Client("us-west-004", "b2-fixture", "fake", client), "b2-store", "intentlock/v1/ops/"}
	return newMulti(primary, az, b2, hash([]byte("fixture"))), m
}

func TestMultiIntegration(t *testing.T) {
	s, m := testMulti(t)
	p, k := keys(t)
	v := vault{s, "ops", p, time.Now}
	old := put(t, v, k, "genesis", "first")
	active := put(t, v, k, old.pin(), "second")
	_, doc, e := v.read(t.Context(), active.pin(), true)
	must(t, e)
	if doc.Text != "second" {
		t.Fatal("wrong revision")
	}
	if _, _, e = v.read(t.Context(), old.pin(), false); e == nil {
		t.Fatal("rollback accepted")
	}
	single := vault{s.cloud, "ops", p, time.Now}
	if _, _, e = single.read(t.Context(), active.pin(), false); e == nil {
		t.Fatal("downgrade accepted")
	}
	changed := *s
	changed.scope = hash([]byte("another-target"))
	other := vault{&changed, "ops", p, time.Now}
	if _, _, e = other.read(t.Context(), active.pin(), false); e == nil {
		t.Fatal("scope change accepted")
	}
	for _, fault := range strings.Fields("governance wrong-version missing-checksum corrupt ledger-outage azure-outage azure-unlocked azure-ambiguous azure-short azure-redirect azure-corrupt azure-wrong-version azure-missing-id azure-missing-date azure-too-large b2-lock-outage b2-short b2-empty b2-governance b2-version b2-denied b2-missing b2-corrupt") {
		t.Run(fault, func(t *testing.T) {
			m.set(fault)
			if _, d, e := v.read(t.Context(), active.pin(), false); e == nil || d.Text != "" {
				t.Fatal("released despite failed replica")
			}
		})
	}
	m.set("")
	_, _, e = v.read(t.Context(), active.pin(), true)
	must(t, e)
}
func TestMultiReconciliation(t *testing.T) {
	for _, fault := range strings.Fields("missing-put-version azure-put-version azure-unlocked b2-put-version b2-denied b2-governance conflict") {
		t.Run(fault, func(t *testing.T) {
			s, m := testMulti(t)
			p, k := keys(t)
			v := vault{s, "ops", p, time.Now}
			b := issue(t, k, "genesis", "synthetic")
			m.set(fault)
			if _, e := v.commit(t.Context(), "genesis", b); e == nil {
				t.Fatal("published partial")
			}
			h, e := s.head(t.Context())
			must(t, e)
			if h.Epoch != 0 {
				t.Fatal("advanced")
			}
			m.mu.Lock()
			if strings.HasPrefix(fault, "azure") && m.calls[b2Host] != 0 {
				t.Error("reached B2 after Azure failure")
			}
			if fault == "missing-put-version" && m.calls[azHost] != 0 {
				t.Error("reached Azure after S3 failure")
			}
			if fault == "b2-denied" && len(m.b2) > 0 {
				t.Error("wrote after access denied")
			}
			m.mu.Unlock()
			m.set("recover")
			c, e := v.commit(t.Context(), "genesis", b)
			must(t, e)
			_, _, e = v.read(t.Context(), c.pin(), true)
			must(t, e)
		})
	}
}
func TestMultiConfiguration(t *testing.T) {
	for _, p := range []string{"INTENTLOCK_OBJECT", "INTENTLOCK_LEDGER"} {
		for _, suffix := range []string{"ACCESS_KEY_ID", "SECRET_ACCESS_KEY", "SESSION_TOKEN"} {
			t.Setenv(p+"_"+suffix, p)
		}
	}
	for _, key := range []string{"INTENTLOCK_B2_KEY_ID", "INTENTLOCK_B2_APPLICATION_KEY", "INTENTLOCK_AZURE_STORAGE_TOKEN"} {
		t.Setenv(key, "fixture-"+key)
	}
	args := []string{"vault-data", owner, table, "vaultfixture", "records", "us-west-004", "b2-store"}
	pub, k := keys(t)
	target, e := plan(args, "ops", pub)
	must(t, e)
	t.Setenv("INTENTLOCK_MULTI_APPROVAL", base64.StdEncoding.EncodeToString(ed25519.Sign(k, canonical(target))))
	_, e = multiBackend(args, "ops", pub)
	must(t, e)
	for i := range args {
		bad := append([]string(nil), args...)
		bad[i] = "x.evil.invalid/"
		if _, e = multiBackend(bad, "ops", pub); e == nil {
			t.Fatal("endpoint override", i)
		}
	}
	for i, alternate := range []string{"vault-other", "333333333333", table + "2", "newaccount", "changed", "eu-central-003", "another-bucket"} {
		bad := append([]string(nil), args...)
		bad[i] = alternate
		if _, e = plan(bad, "ops", pub); e != nil {
			t.Fatal("bad alternate", e)
		}
		if _, e = multiBackend(bad, "ops", pub); e == nil {
			t.Fatal("scope substitution", i)
		}
	}
	other, _ := keys(t)
	if _, e = multiBackend(args, "ops", other); e == nil {
		t.Fatal("key substitution")
	}
	if _, e = multiBackend(args, "ops2", pub); e == nil {
		t.Fatal("vault substitution")
	}
	t.Setenv("INTENTLOCK_AZURE_STORAGE_TOKEN", "")
	if _, e = multiBackend(args, "ops", pub); e == nil {
		t.Fatal("partial credentials")
	}
}

func TestMultiLostAckAndRollback(t *testing.T) {
	s, m := testMulti(t)
	p, k := keys(t)
	v := vault{s, "ops", p, time.Now}
	old := put(t, v, k, "genesis", "old")
	proposal := issue(t, k, old.pin(), "new")
	m.set("lost-ack")
	if _, e := v.commit(t.Context(), old.pin(), proposal); e != conflict {
		t.Fatal(e)
	}
	m.set("")
	expected := "2:" + hash(proposal)
	c, d, e := v.read(t.Context(), expected, true)
	must(t, e)
	if d.Text != "new" {
		t.Fatal("lost commit")
	}
	refs, e := parseManifest(c.Version, s.scope)
	must(t, e)
	if refs.IDs[1] == "" {
		t.Fatal("no version")
	}
	// Put an older, correctly signed record at the latest B2 location.
	m.mu.Lock()
	key := "/b2-store/" + s.key(c)
	saved := m.b2[key]
	staleBlob := saved
	staleBlob.b = m.b2["/b2-store/"+s.key(old)].b
	m.b2[key] = staleBlob
	m.mu.Unlock()
	if _, r, e := v.read(t.Context(), expected, false); e == nil || r.Text != "" {
		t.Fatal("stale replica released")
	}
	m.mu.Lock()
	m.b2[key] = saved
	m.rows = m.rows[:1]
	m.mu.Unlock()
	if _, r, e := v.read(t.Context(), expected, false); e == nil || r.Text != "" {
		t.Fatal("stale ledger released")
	}
}

func TestMultiConcurrentWriters(t *testing.T) {
	s, m := testMulti(t)
	p, k := keys(t)
	v := vault{s, "ops", p, time.Now}
	old := put(t, v, k, "genesis", "old")
	const n = 8
	results := make(chan checkpoint, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		proposal := issue(t, k, old.pin(), fmt.Sprintf("revision-%d", i))
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			c, e := v.commit(t.Context(), old.pin(), proposal)
			if e == nil {
				results <- c
			}
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	if len(results) != 1 {
		t.Fatalf("got %d winners", len(results))
	}
	winner := <-results
	_, _, e := v.read(t.Context(), winner.pin(), true)
	must(t, e)
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.rows) != 2 {
		t.Fatal("duplicate committed epoch")
	}
}

func TestMultiCancellationAndApproval(t *testing.T) {
	s, _ := testMulti(t)
	pub, key := keys(t)
	v := vault{s, "ops", pub, time.Now}
	c := put(t, v, key, "genesis", "example")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, e := s.load(ctx, c); e == nil {
		t.Fatal("cancelled read succeeded")
	}
	targets := []string{"vault-data", owner, table, "vaultfixture", "records", "us-west-004", "b2-store"}
	kd := dir(t)
	private, e := signingKey(kd, true)
	must(t, e)
	pk := private.Public().(ed25519.PublicKey)
	call := func(args []string) []byte {
		t.Helper()
		b, e := command(t.Context(), args, bytes.NewReader(nil), io.Discard, time.Now)
		must(t, e)
		return b
	}
	details := call(append(append([]string{"plan-multi"}, targets...), "ops", hex.EncodeToString(pk)))
	sig := call(append(append([]string{"approve-multi", kd}, targets...), "ops"))
	decoded, e := base64.StdEncoding.DecodeString(string(sig))
	must(t, e)
	if !ed25519.Verify(pk, details, decoded) {
		t.Fatal("approval mismatch")
	}
	if _, e = authenticate(details, "ops", pk); e == nil {
		t.Fatal("plan interpreted as policy")
	}
}

func FuzzMultiManifest(f *testing.F) {
	scope := hash([]byte("scope"))
	seed := manifest{scope, [3]string{"s3-v1", "2026-12-20T00:00:00.0000000Z", "b2-v1"}}
	f.Add(seed.encode())
	f.Add("mc1.")
	f.Add("not-a-manifest")
	f.Fuzz(func(t *testing.T, s string) {
		m, e := parseManifest(s, scope)
		if e == nil && (m.encode() != s || m.Scope != scope || !azureVersion(m.IDs[1])) {
			t.Fatal("noncanonical manifest")
		}
	})
}
