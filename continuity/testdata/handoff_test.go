// Copyright 2026 Protocol-X.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func sampleTransfer(t testing.TB) (profile, Certificate) {
	p := fleetExample()
	p.Route.Steps = demo().Steps
	var priv []ed25519.PrivateKey
	for range 6 {
		pub, key, e := ed25519.GenerateKey(nil)
		if e != nil {
			t.Fatal(e)
		}
		s := hex.EncodeToString(pub)
		switch len(priv) {
		case 0:
			p.Fleet.Identity = s
		case 1:
			p.Fleet.Consent = s
		default:
			p.Continuity.Witnesses = append(p.Continuity.Witnesses, s)
		}
		priv = append(priv, key)
	}
	for _, s := range []string{"one", "two"} {
		p.Continuity.Sites = append(p.Continuity.Sites, Region{uint64(len(p.Continuity.Sites) + 1), hash([]byte(s)), hash([]byte(s + "-client")), p.Fleet.Endpoints})
	}
	h := digestJSON(p)
	now := time.Now().Unix()
	m := Move{h, "genesis", hash([]byte("nonce")), h, h, h, 1, []string{"1:" + h, "2:" + h}, 0, now, now + 120}
	c := Certificate{Plan: m, Identity: ed25519.Sign(priv[0], m.message("identity-handoff")), Consent: ed25519.Sign(priv[1], m.message("consent-handoff"))}
	for i, key := range p.Continuity.Witnesses[:3] {
		c.Votes = append(c.Votes, Vote{key, ed25519.Sign(priv[i+2], m.message("witness-handoff"))})
	}
	return p, c
}
func TestTransfer(t *testing.T) {
	p, c := sampleTransfer(t)
	if !p.configValid() || !c.valid(p, true) || !c.Plan.fresh() {
		t.Fatal("valid transfer")
	}
	for _, change := range []func(*Certificate){
		func(x *Certificate) { x.Plan.Generation++ }, func(x *Certificate) { x.Plan.Profile = x.Plan.Nonce },
		func(x *Certificate) { x.Plan.Parent = x.Plan.Nonce }, func(x *Certificate) { x.Plan.Issued-- },
		func(x *Certificate) { x.Plan.Slots = []string{"1:short", "2:short"} }, func(x *Certificate) { x.Plan.Denied = 1 },
		func(x *Certificate) { x.Votes = x.Votes[:2] }, func(x *Certificate) { x.Identity = x.Consent },
		func(x *Certificate) { x.Plan.Nonce = x.Plan.Profile }, func(x *Certificate) { x.Plan.Expires-- },
		func(x *Certificate) { x.Plan.Confirmation = x.Plan.Nonce }, func(x *Certificate) { x.Plan.Enrollment = x.Plan.Nonce },
		func(x *Certificate) { x.Plan.Approval = x.Plan.Nonce },
	} {
		x := c
		change(&x)
		if x.valid(p, true) {
			t.Fatal("accepted modified proof")
		}
	}
	p.Continuity.Witnesses[2] = p.Fleet.Identity
	if p.configValid() {
		t.Fatal("key sharing")
	}
}
func TestStopsNeverClear(t *testing.T) {
	_, c := sampleTransfer(t)
	for old := range uint8(4) {
		for next := range uint8(4) {
			a := c.Plan
			a.Denied = old
			b := a
			b.Denied = next
			b.Generation++
			if b.extends(a) != (old&next == old) {
				t.Fatal(old, next)
			}
			b.Slots = []string{a.Slots[1], a.Slots[0]}
			if b.extends(a) {
				t.Fatal("rewritten slot")
			}
		}
	}
}
func FuzzTransfer(f *testing.F) {
	p, c := sampleTransfer(f)
	b, _ := json.Marshal(c)
	f.Add(b)
	f.Add([]byte("{}"))
	f.Add([]byte("null"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 16384 {
			return
		}
		var v Certificate
		if canonical(b, &v) && v.valid(p, true) && v.token() != c.token() {
			t.Fatal("scope changed")
		}
	})
}

func TestWitnessRestart(t *testing.T) {
	p, c := sampleTransfer(t)
	d := t.TempDir()
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Continuity.Witnesses[0] = hex.EncodeToString(pub)
	if err = os.WriteFile(filepath.Join(d, "signing.seed"), key.Seed(), 0600); err != nil {
		t.Fatal(err)
	}
	m := c.Plan
	m.Profile = digestJSON(p)
	vote := func(v Move, want bool) {
		t.Helper()
		if (attest(d, v, p) == nil) != want {
			t.Fatalf("unexpected vote for %d mask %d", v.Generation, v.Denied)
		}
	}
	vote(m, true)
	vote(m, true)
	x := m
	x.Nonce = hash([]byte("changed"))
	vote(x, false)
	x = m
	x.Denied = 2
	vote(x, true)
	vote(m, false)
	y := x
	y.Generation = 3
	vote(y, false)
	y.Generation = 2
	y.Parent = digestJSON(x)
	vote(y, true)
	vote(x, false)
	if err = os.WriteFile(filepath.Join(d, m.Profile+".floor"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	vote(y, false)
}
