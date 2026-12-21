// Copyright 2026 Protocol-X.
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func demo() Batch {
	s := exampleChange("edit").Scope
	next := s
	next.Relation = "comment"
	next.Version = digestJSON([]string{s.Version, s.Relation, s.Payload})
	return Batch{hash([]byte("task")), hash([]byte("read")), []WorkflowScope{s, next}}
}
func TestBatch(t *testing.T) {
	b := demo()
	full, ok := b.apply()
	if !ok {
		t.Fatal("valid")
	}
	b.Steps = b.Steps[:1]
	part, ok := b.apply()
	if !ok || part.TargetDigest == full.TargetDigest {
		t.Fatal("lost order")
	}
	for _, mut := range []func(*Batch){
		func(b *Batch) { b.Steps = nil },
		func(b *Batch) { b.Steps = append(b.Steps, b.Steps[0]) },
		func(b *Batch) { b.Steps[1].Relation = "create" },
		func(b *Batch) { b.Steps[1].Subject = "user:other" },
		func(b *Batch) { b.Steps[1].Policy = b.Task },
		func(b *Batch) { b.Steps[1].Verifier = b.Task },
		func(b *Batch) { b.Steps[1].Version = b.Task },
		func(b *Batch) { b.Origin = strings.Repeat("0", 64) },
		func(b *Batch) { b.Steps[0], b.Steps[1] = b.Steps[1], b.Steps[0] },
	} {
		x := demo()
		mut(&x)
		if _, ok := x.apply(); ok {
			t.Fatal("unsafe mutation")
		}
	}
}
func testProfile() profile {
	b := demo()
	var p profile
	p.Scope.Principal = "alice"
	p.Scope.Task = b.Task
	p.Route = Route{hash([]byte("user")), hash([]byte("live")), "/run/live", "/shared/read.txt", b.Steps}
	p.Authority = hash([]byte("authority"))
	p.Monitor = hash([]byte("monitor"))
	p.Public = hash([]byte("public"))
	p.Registry = hash([]byte("registry"))
	return p
}
func TestIndependentRoles(t *testing.T) {
	p := testProfile()
	if !p.routeValid() {
		t.Fatal("valid")
	}
	keys := []*string{&p.Public, &p.Monitor, &p.Registry, &p.Authority, &p.Route.User, &p.Route.Revoker, &p.Route.Steps[0].Verifier}
	for i, k := range keys {
		old := *k
		for j, v := range keys {
			if i != j {
				*k = *v
				if p.routeValid() {
					t.Fatal(i, j)
				}
			}
		}
		*k = old
	}
}
func TestRevocationLock(t *testing.T) {
	p := testProfile()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	p.Route.Status = dir
	pub, priv, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	p.Route.Revoker = hex.EncodeToString(pub)
	raw, _ := json.Marshal(p)
	pin := hash(raw)
	fn := filepath.Join(dir, "profile")
	put := func(f string, b []byte) {
		if e := os.WriteFile(f, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	put(fn, raw)
	now := time.Now().Unix()
	g := liveGate{dir, p.Route.Revoker, pin, "approval", "event", now}
	if g.active() {
		t.Fatal("missing status")
	}
	set := func(l Lease) {
		data, _ := json.Marshal(l)
		path := filepath.Join(dir, pin+".lease")
		put(path, data)
		put(path+".sig", ed25519.Sign(priv, append([]byte("IntentLock/G11/lease/v1\n"), data...)))
	}
	l := Lease{pin, "approval", "event", true, now, now + 15}
	set(l)
	f, e := g.check()
	if e != nil {
		t.Fatal(e)
	}
	other, e := secureOpen(dir, true)
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	if unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB) != unix.EWOULDBLOCK {
		t.Fatal("release not serialized")
	}
	f.Close()
	if unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil || g.active() {
		t.Fatal("contended")
	}
	unix.Flock(int(other.Fd()), unix.LOCK_UN)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if revoke(fn, pin) != nil {
				t.Error("revoke")
			}
		}()
	}
	wg.Wait()
	set(l)
	if g.active() {
		t.Fatal("resurrected")
	}
}
func FuzzBatch(f *testing.F) {
	b, _ := json.Marshal(demo())
	f.Add(b)
	f.Add([]byte("{}"))
	f.Add(append(b, ' '))
	f.Add([]byte("null"))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, ok := batchTrial(data)
		if !ok {
			return
		}
		var x Batch
		json.Unmarshal(data, &x)
		raw, _ := json.Marshal(x)
		if !bytes.Equal(data, raw) || len(x.Steps) == 0 || len(x.Steps) > 6 || got.PlanDigest != hash(data) || !nonzero(got.TargetDigest) || got.Action != Write {
			t.Fatal("effect")
		}
	})
}
