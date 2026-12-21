// Copyright 2026 Protocol-X.
package main

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func fleetExample() profile {
	p := testProfile()
	p.Fleet = Fleet{123, hash([]byte("CA")), hash([]byte("identity")), hash([]byte("consent")), []string{"https://host.example:2379", "https://127.0.0.1:2380", "https://[::1]:2381"}}
	return p
}
func TestFleetBoundary(t *testing.T) {
	p := fleetExample()
	if !p.fleetValid() {
		t.Fatal("valid profile")
	}
	for _, v := range []string{"http://host.example:123", "https://host.example:0", "https://host.example:99999", "https://name@host.example:123", "https://host.example:123/", "https://host.example:123?x", "https://host.example:123,other:789", "https://host.example:123\n", p.Fleet.Endpoints[1]} {
		p.Fleet.Endpoints[0] = v
		if p.fleetValid() {
			t.Fatal(v)
		}
	}
	p = fleetExample()
	for _, v := range []string{p.Public, p.Registry, p.Authority, p.Monitor, p.Route.User, p.Route.Revoker, p.Route.Steps[0].Verifier, p.Fleet.Consent, strings.Repeat("0", 64)} {
		p.Fleet.Identity = v
		if p.fleetValid() {
			t.Fatal("shared key")
		}
	}
}
func FuzzScopeKeys(f *testing.F) {
	f.Add("org", "worker", "user:alice")
	f.Add("tenant", "\n", "\"")
	f.Fuzz(func(t *testing.T, tenant, stream, user string) {
		p := fleetExample()
		p.Tenant = tenant
		p.Stream = stream
		p.Scope.Principal = user
		for _, k := range []string{p.slot(0), p.identityKey()} {
			if !strings.HasPrefix(k, "/il12/") || strings.ContainsAny(k, "\n\r \t\"\\") || len(k) > 100 {
				t.Fatal("unsafe key")
			}
		}
	})
}

// Run against the disposable cluster only. Never point the harness at an existing deployment.
func TestContendedSlot(t *testing.T) {
	path := os.Getenv("IL12_RACE_PROFILE")
	if path == "" {
		t.Skip("integration fixture")
	}
	b, e := os.ReadFile(path)
	var p profile
	if e != nil || json.Unmarshal(b, &p) != nil || !p.valid() {
		t.Fatal("profile")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	j := Journal{profile: p, prev: "genesis"}
	j.Stream = "contention"
	var wait sync.WaitGroup
	wins := make(chan string, 12)
	for i := range 12 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			next := "1:" + hash([]byte(strconv.Itoa(i)))
			if j.reserve(ctx, 0, next, false) {
				wins <- next
			}
		}()
	}
	wait.Wait()
	close(wins)
	if len(wins) != 1 {
		t.Fatalf("winners %d", len(wins))
	}
	winner := <-wins
	if j.reserve(ctx, 0, winner, false) || !j.reserve(ctx, 0, winner, true) || j.reserve(ctx, 0, "1:"+hash([]byte("other")), true) {
		t.Fatal("recovery mismatch")
	}
	j.prev = winner
	second := "2:" + hash([]byte("second"))
	if !j.reserve(ctx, 1, second, false) || j.head(ctx, 0, winner, hash([]byte("pin"))) {
		t.Fatal("stale tip")
	}
	j.prev = "genesis"
	if j.reserve(ctx, 0, winner, true) {
		t.Fatal("recovery rollback")
	}
}
