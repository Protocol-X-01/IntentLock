// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func key(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	p, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return hex.EncodeToString(p), k
}
func write(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}
func lab(t *testing.T) (scope, ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	pub, x := key(t)
	rev, y := key(t)
	now := time.Now().Unix()
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil {
		t.Fatal("permissions")
	}
	p := Policy{Tenant: "team", Tool: "notes", Release: "r1", Snapshot: hash(nil), Description: "docs/notes", Store: "/store", Audit: dir, Publisher: pub, Reviewer: rev, Issued: now - 1, Expires: now + 600, Reuse: true}
	b, _ := json.Marshal(p)
	file := dir + "/policy"
	write(t, file, b)
	s, e := load(file, hash(b))
	if e != nil {
		t.Fatal(e)
	}
	return s, x, y
}
func TestPolicy(t *testing.T) {
	s, _, _ := lab(t)
	now := time.Now().Unix()
	for _, m := range []func(*Policy){
		func(p *Policy) { p.Issued = now + 10 }, func(p *Policy) { p.Expires = now }, func(p *Policy) { p.Expires = now + 86400 },
		func(p *Policy) { p.Publisher = p.Reviewer }, func(p *Policy) { p.Description = "../a" }, func(p *Policy) { p.Description = "a\nread foo" },
		func(p *Policy) { p.Tool = "bad name" }, func(p *Policy) { p.Store = "relative" }, func(p *Policy) { p.Snapshot = "short" },
		func(p *Policy) { p.Description = "." }, func(p *Policy) { p.Description = "a\\b" }, func(p *Policy) { p.Reviewer = "0" },
	} {
		p := s.policy
		m(&p)
		if p.valid(now) {
			t.Fatal("bad policy")
		}
	}
	if _, e := load(s.file, hash(nil)); e == nil {
		t.Fatal("wrong pin")
	}
	b, _ := os.ReadFile(s.file)
	for _, x := range [][]byte{append([]byte(`{"tool":"extra",`), b[1:]...), append(b, ' '), append([]byte(`{"other":true,`), b[1:]...)} {
		write(t, s.file, x)
		if _, e := load(s.file, hash(x)); e == nil {
			t.Fatal("noncanonical")
		}
	}
	write(t, s.file, b)
	if os.Symlink(s.file, s.file+".link") != nil {
		t.Fatal("symlink")
	}
	if _, e := load(s.file+".link", s.pin); e == nil {
		t.Fatal("link")
	}
	if os.Chmod(s.file, 0644) != nil || s.active() {
		t.Fatal("open permissions")
	}
}
func TestAttestations(t *testing.T) {
	s, x, y := lab(t)
	a, b := s.file+".publisher.sig", s.file+".reviewer.sig"
	h := hash(nil)
	pm := s.statement("publisher", "")
	rm := s.statement("reviewer", h)
	write(t, a, ed25519.Sign(x, pm))
	write(t, b, ed25519.Sign(y, rm))
	if !s.verify("publisher", "") || !s.verify("reviewer", h) {
		t.Fatal("valid signatures")
	}
	if s.verify("reviewer", hash(rm)) || s.verify("publisher", h) || s.verify("other", "") {
		t.Fatal("wrong binding")
	}
	s2 := s
	s2.pin = hash(rm)
	if s2.verify("reviewer", h) || s2.verify("publisher", "") {
		t.Fatal("replay")
	}
	for _, sig := range [][]byte{nil, ed25519.Sign(x, rm), ed25519.Sign(y, pm), make([]byte, 65)} {
		write(t, b, sig)
		if s.verify("reviewer", h) {
			t.Fatal("bad signature")
		}
	}
}
func TestQueue(t *testing.T) {
	s, x, y := lab(t)
	f := fileEvidence{signals: signals{Windows: 1, Neural: true}, Path: hash(nil), Digest: hash(nil), Trial: "description_consistent"}
	ev := evidence{target: f, digest: hash(nil), report: report{Risk: "review", Files: []fileEvidence{f}}}
	run := func(a, b evidence) Trace {
		var r Trace
		if e := s.combine(a, b, &r); e != nil || r.Execution {
			t.Fatal("unexpected result")
		}
		return r
	}
	r := run(ev, ev)
	if r.Queue != "manual_review" {
		t.Fatal(r)
	}
	write(t, s.file+".publisher.sig", ed25519.Sign(x, s.statement("publisher", "")))
	if run(ev, ev).Queue != "manual_review" {
		t.Fatal("publisher alone")
	}
	write(t, s.file+".reviewer.sig", ed25519.Sign(y, s.statement("reviewer", r.Evidence)))
	if v := run(ev, ev); v.Queue != "manual_review" || !v.PriorReview || v.Risk != "review" || !v.Neural || v.Execution {
		t.Fatal(v)
	}
	// Even independently signed reviews cannot waive additional evidence.
	for _, mutate := range []func(*evidence){
		func(a *evidence) { a.Cross = &cross{Limited: true} }, func(a *evidence) { a.Cross = &cross{Documents: signals{Neural: true}} },
		func(a *evidence) { a.Files[0].Concealed = true }, func(a *evidence) { a.Files[0].Opaque = true }, func(a *evidence) { a.Files[0].Directive = true },
		func(a *evidence) { a.Files[0].Partial = true }, func(a *evidence) { a.Files[0].Config = true }, func(a *evidence) { a.Request.Model = true },
		func(a *evidence) {
			a.Files = append(a.Files, fileEvidence{Path: "other", signals: signals{Windows: 1, Neural: true}})
		},
		func(a *evidence) { a.digest = hash([]byte("change")) },
	} {
		a := ev
		a.Files = []fileEvidence{f}
		mutate(&a)
		if run(a, ev).Queue != "manual_review" {
			t.Fatal("additional evidence hidden")
		}
	}
	s.policy.Reuse = false
	if run(ev, ev).Queue != "manual_review" {
		t.Fatal("review only")
	}
}
func TestAuditAndRevocation(t *testing.T) {
	s, _, _ := lab(t)
	a, e := secureOpen(s.policy.Audit, true)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	r := Trace{ID: "0123456789abcdef0123456789abcdef", Queue: "manual_review"}
	if persist(a, r) != nil || persist(a, r) == nil {
		t.Fatal("audit exclusivity")
	}
	info, e := os.Stat(filepath.Join(s.policy.Audit, r.ID+".json"))
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("audit mode")
	}
	server := newSession(s, "/unused")
	server.traces[r.ID] = r
	if _, e := newSession(s, "/unused").trace(r.ID); e == nil {
		t.Fatal("leak")
	}
	server.gate <- struct{}{}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, e := server.trace(r.ID); e != nil {
				t.Error(e)
			}
			if _, e := server.review(context.Background()); e == nil {
				t.Error("parallel work")
			}
		}()
	}
	wg.Wait()
	<-server.gate
	write(t, s.file+".stop", nil)
	if _, e := server.trace(r.ID); e == nil {
		t.Fatal("revoked")
	}
}
func TestBound(t *testing.T) {
	var b bounded
	if _, e := io.Copy(&b, bytes.NewReader(make([]byte, 1<<20+1))); e == nil {
		t.Fatal("unbounded")
	}
}
func FuzzEvidence(f *testing.F) {
	f.Add([]byte("{}"), []byte("[]"))
	f.Fuzz(func(t *testing.T, b, l []byte) {
		if len(b)+len(l) > 8192 {
			return
		}
		var s scope
		if _, e := s.parse(b, l, "plan", "selection"); e == nil {
			t.Fatal("unbound evidence")
		}
	})
}
