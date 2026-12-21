// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

const table = "arn:aws:dynamodb:us-east-1:222222222222:table/control"
const owner = "111111111111"

type loopback struct {
	target    *url.URL
	transport http.RoundTripper
}

func (l loopback) RoundTrip(r *http.Request) (*http.Response, error) {
	req := r.Clone(r.Context())
	req.Host = req.URL.Host
	req.URL.Scheme = l.target.Scheme
	req.URL.Host = l.target.Host
	return l.transport.RoundTrip(req)
}

type mockObject struct {
	b                        []byte
	checksum, until, version string
}
type mockAWS struct {
	t       *testing.T
	mu      sync.Mutex
	objects map[string]mockObject
	rows    []json.RawMessage
	fault   string
}

func (m *mockAWS) set(s string) { m.mu.Lock(); defer m.mu.Unlock(); m.fault = s }
func (m *mockAWS) serve(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.TLS == nil || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
		m.t.Error("missing TLS or SDK auth")
	}
	switch r.Host {
	case "vault-data.s3.us-east-1.amazonaws.com":
		m.object(w, r)
	case "222222222222.ddb.us-east-1.amazonaws.com":
		m.db(w, r)
	default:
		m.t.Error("unexpected host", r.Host)
		w.WriteHeader(400)
	}
}
func (m *mockAWS) object(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Amz-Expected-Bucket-Owner") != owner || !strings.HasPrefix(r.URL.Path, "/intentlock/v1/ops/") {
		m.t.Error("missing object scope")
	}
	o, exists := m.objects[r.URL.Path]
	switch r.Method {
	case "PUT":
		if r.Header.Get("If-None-Match") != "*" || r.Header.Get("X-Amz-Object-Lock-Mode") != "COMPLIANCE" {
			m.t.Error("missing retention or precondition")
		}
		if exists {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(412)
			io.WriteString(w, "<Error><Code>PreconditionFailed</Code></Error>")
			return
		}
		b, e := io.ReadAll(r.Body)
		if e != nil || !strings.Contains(r.URL.Path, hash(b)) {
			m.t.Error("body mismatch")
		}
		sum := r.Header.Get("X-Amz-Checksum-Sha256")
		if sum != checksum(checkpoint{Digest: hash(b)}) {
			m.t.Error("checksum")
		}
		until := r.Header.Get("X-Amz-Object-Lock-Retain-Until-Date")
		if _, err := time.Parse(time.RFC3339, until); err != nil {
			m.t.Error("invalid retention date")
		}
		id := fmt.Sprintf("opaque-%d", len(m.objects)+1)
		m.objects[r.URL.Path] = mockObject{b, sum, until, id}
		if m.fault != "missing-put-version" {
			w.Header().Set("X-Amz-Version-Id", id)
		}
	case "GET":
		if !exists {
			w.WriteHeader(404)
			return
		}
		if r.URL.Query().Get("versionId") != o.version && m.fault != "recover" {
			m.t.Error("not pinned")
		}
		if r.Header.Get("X-Amz-Checksum-Mode") != "ENABLED" {
			m.t.Error("no checksum mode")
		}
		mode := "COMPLIANCE"
		switch m.fault {
		case "wrong-version":
			o.version = "wrong"
		case "short":
			o.until = "2000-01-01T00:00:00Z"
		case "governance":
			mode = "GOVERNANCE"
		case "missing-lock":
			mode = ""
		case "missing-until":
			o.until = ""
		case "missing-checksum":
			o.checksum = ""
		case "wrong-checksum":
			o.checksum = base64.StdEncoding.EncodeToString(make([]byte, 32))
		case "corrupt":
			o.b = append(bytes.Clone(o.b), 'x')
		case "missing":
			w.WriteHeader(404)
			return
		}
		for k, v := range map[string]string{"X-Amz-Version-Id": o.version, "X-Amz-Checksum-Sha256": o.checksum, "X-Amz-Object-Lock-Mode": mode, "X-Amz-Object-Lock-Retain-Until-Date": o.until} {
			if v != "" {
				w.Header().Set(k, v)
			}
		}
		w.Write(o.b)
	default:
		m.t.Error("unexpected method", r.Method)
		w.WriteHeader(400)
	}
}
func (m *mockAWS) db(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.0")
	var in struct {
		TableName, ConditionExpression, KeyConditionExpression string
		ConsistentRead, ScanIndexForward                       *bool
		Limit                                                  int
		Item                                                   json.RawMessage
		Key                                                    map[string]map[string]string
		ExpressionAttributeNames                               map[string]string
		ExpressionAttributeValues                              map[string]map[string]string
	}
	if json.NewDecoder(r.Body).Decode(&in) != nil || in.TableName != table {
		m.t.Error("bad request scope")
	}
	if m.fault == "ledger-outage" {
		w.WriteHeader(503)
		io.WriteString(w, `{"__type":"ServiceUnavailable"}`)
		return
	}
	switch r.Header.Get("X-Amz-Target") {
	case "DynamoDB_20120810.Query":
		if !aws.ToBool(in.ConsistentRead) || in.ScanIndexForward == nil || *in.ScanIndexForward || in.Limit != 1 || in.KeyConditionExpression != "#v = :v" || in.ExpressionAttributeValues[":v"]["S"] != "ops" {
			m.t.Error("unsafe query")
		}
		if len(m.rows) == 0 {
			io.WriteString(w, `{"Count":0,"Items":[]}`)
			return
		}
		fmt.Fprintf(w, `{"Count":1,"Items":[%s]}`, m.rows[len(m.rows)-1])
	case "DynamoDB_20120810.GetItem":
		epoch := in.Key["epoch"]["N"]
		n, err := strconv.Atoi(epoch)
		if !aws.ToBool(in.ConsistentRead) || in.Key["vault"]["S"] != "ops" || err != nil || n < 1 || strconv.Itoa(n) != epoch {
			m.t.Error("unsafe historical read")
			return
		}
		for _, raw := range m.rows {
			var record map[string]map[string]string
			if json.Unmarshal(raw, &record) != nil {
				m.t.Error("malformed ledger row")
				return
			}
			if record["epoch"]["N"] == epoch {
				fmt.Fprintf(w, `{"Item":%s}`, raw)
				return
			}
		}
		io.WriteString(w, `{}`)
	case "DynamoDB_20120810.PutItem":
		if in.ConditionExpression != "attribute_not_exists(#v) AND attribute_not_exists(#n)" || in.ExpressionAttributeNames["#n"] != "epoch" || in.ExpressionAttributeNames["#v"] != "vault" {
			m.t.Error("unconditional write")
		}
		var pending map[string]map[string]string
		if json.Unmarshal(in.Item, &pending) != nil {
			m.t.Error("malformed ledger row")
		}
		duplicate := false
		for _, raw := range m.rows {
			var existing map[string]map[string]string
			if json.Unmarshal(raw, &existing) != nil {
				m.t.Error("malformed existing row")
			}
			if existing["epoch"]["N"] == pending["epoch"]["N"] {
				duplicate = true
			}
		}
		if m.fault == "conflict" || duplicate {
			w.WriteHeader(400)
			io.WriteString(w, `{"__type":"ConditionalCheckFailedException"}`)
			return
		}
		m.rows = append(m.rows, in.Item)
		if m.fault == "lost-ack" {
			w.WriteHeader(503)
			io.WriteString(w, `{"__type":"ServiceUnavailable"}`)
			return
		}
		io.WriteString(w, "{}")
	default:
		m.t.Error("unknown db operation")
		w.WriteHeader(400)
	}
}
func fakeCloud(t *testing.T) (*cloud, *mockAWS) {
	m := &mockAWS{t: t, objects: make(map[string]mockObject)}
	ts := httptest.NewTLSServer(http.HandlerFunc(m.serve))
	t.Cleanup(ts.Close)
	target, e := url.Parse(ts.URL)
	must(t, e)
	transport := ts.Client().Transport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.TLSClientConfig.MinVersion = tls.VersionTLS12
	t.Cleanup(transport.CloseIdleConnections)
	cfg := aws.Config{Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider("fixture", "fixture", "fixture"), RetryMaxAttempts: 1, HTTPClient: &http.Client{Transport: loopback{target, transport}, Timeout: 3 * time.Second}}
	return &cloud{s3.NewFromConfig(cfg), dynamodb.NewFromConfig(cfg), "vault-data", owner, table, "ops"}, m
}
func TestSDKLoopback(t *testing.T) {
	s, m := fakeCloud(t)
	p, k := keys(t)
	v := vault{s, "ops", p, time.Now}
	first := put(t, v, k, "genesis", "first")
	next := put(t, v, k, first.pin(), "second")
	_, d, e := v.read(t.Context(), next.pin(), true)
	must(t, e)
	if d.Text != "second" {
		t.Fatal("wrong version")
	}
	for _, fault := range strings.Fields("governance missing-lock short wrong-version missing-until missing-checksum wrong-checksum corrupt missing ledger-outage") {
		t.Run(fault, func(t *testing.T) {
			m.set(fault)
			if _, doc, e := v.read(t.Context(), next.pin(), false); e == nil || doc.Text != "" {
				t.Fatal("fail open")
			}
		})
	}
}
func TestCloudInterruptedStaging(t *testing.T) {
	for _, fault := range []string{"missing-put-version", "short", "governance", "conflict"} {
		t.Run(fault, func(t *testing.T) {
			s, m := fakeCloud(t)
			p, k := keys(t)
			v := vault{s, "ops", p, time.Now}
			b := issue(t, k, "genesis", "recover")
			m.set(fault)
			if _, e := v.commit(t.Context(), "genesis", b); e == nil {
				t.Fatal("advanced")
			}
			old, e := s.head(t.Context())
			must(t, e)
			if old.Epoch != 0 {
				t.Fatal("ledger changed")
			}
			m.set("recover")
			c, e := v.commit(t.Context(), "genesis", b)
			must(t, e)
			if c.Version != "opaque-1" {
				t.Fatal("orphan not reused")
			}
		})
	}
}
func TestCloudConfig(t *testing.T) {
	for _, prefix := range []string{"INTENTLOCK_OBJECT", "INTENTLOCK_LEDGER"} {
		for _, key := range []string{"ACCESS_KEY_ID", "SECRET_ACCESS_KEY", "SESSION_TOKEN"} {
			t.Setenv(prefix+"_"+key, "fixture")
		}
	}
	if _, e := cloudBackend("vault-data", owner, table, "ops"); e == nil {
		t.Fatal("shared session")
	}
	t.Setenv("INTENTLOCK_LEDGER_ACCESS_KEY_ID", "distinct")
	_, e := cloudBackend("vault-data", owner, table, "ops")
	must(t, e)
	if _, e := cloudBackend("https://unknown", owner, table, "ops"); e == nil {
		t.Fatal("custom endpoint")
	}
	t.Setenv("INTENTLOCK_LEDGER_SESSION_TOKEN", "")
	if _, e := cloudBackend("vault-data", owner, table, "ops"); e == nil {
		t.Fatal("no session")
	}
}
