// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func makePolicy(t *testing.T) (drPolicy, []ed25519.PrivateKey) {
	p := drPolicy{Vault: "ops", Mode: "local-lab", Genesis: "1:" + hash([]byte("genesis"))}
	var k []ed25519.PrivateKey
	for i := 0; i < 8; i++ {
		pub, key := keys(t)
		v := hex.EncodeToString(pub)
		switch {
		case i == 0:
			p.Public = v
		case i < 4:
			p.Custodians = append(p.Custodians, v)
		default:
			p.Witnesses = append(p.Witnesses, v)
		}
		k = append(k, key)
	}
	for range 3 {
		p.Sites = append(p.Sites, []string{dir(t), dir(t)})
	}
	if !p.valid() {
		t.Fatal("invalid policy")
	}
	return p, k
}
func TestRecoveryQuorum(t *testing.T) {
	p, k := makePolicy(t)
	now := time.Now().Unix()
	q := p.ask(p.Genesis, "audit", 1, now)
	ev := evidence{}
	for i := 1; i < 3; i++ {
		ev.Custodians = append(ev.Custodians, q.cast(k[i], "custodian"))
	}
	for i := 4; i < 7; i++ {
		ev.Witnesses = append(ev.Witnesses, q.cast(k[i], "witness"))
	}
	if !q.approved(p, ev, now) {
		t.Fatal("valid denied")
	}
	for _, v := range []evidence{
		{ev.Custodians[:1], ev.Witnesses}, {ev.Custodians, ev.Witnesses[:2]},
		{[]vote{ev.Custodians[0], ev.Custodians[0]}, ev.Witnesses},
		{ev.Custodians, []vote{ev.Witnesses[0], ev.Witnesses[0], ev.Witnesses[1]}},
		{ev.Custodians, []vote{ev.Witnesses[0], ev.Witnesses[1], q.cast(k[1], "witness")}},
		{ev.Custodians, []vote{ev.Witnesses[0], ev.Witnesses[1], q.cast(k[6], "custodian")}},
	} {
		if q.approved(p, v, now) {
			t.Fatal("invalid quorum")
		}
	}
	for _, f := range []func(*challenge){
		func(v *challenge) { v.Nonce = hash([]byte("swap")) },
		func(v *challenge) { v.Action = "restore" },
		func(v *challenge) { v.Tip = "2:" + hash([]byte("fork")) },
		func(v *challenge) { v.Site = 0 },
		func(v *challenge) { v.Expires++ },
		func(v *challenge) { v.Policy = q.Nonce },
	} {
		x := q
		f(&x)
		if x.approved(p, ev, now) {
			t.Fatal("scope mismatch")
		}
	}
	if q.approved(p, ev, now+120) || q.approved(p, ev, now-1) {
		t.Fatal("stale")
	}
	p.Witnesses[0] = p.Custodians[0]
	if p.valid() {
		t.Fatal("key reuse")
	}
}
func TestRecoveryThreeSites(t *testing.T) {
	ctx := t.Context()
	p, k := makePolicy(t)
	p.Mode = "multi"
	a, ma := testMulti(t)
	b, mb := testMulti(t)
	c, mc := testMulti(t)
	mk := func(s *multi) vault { return vault{s, p.Vault, k[0].Public().(ed25519.PublicKey), time.Now} }
	src, secondary, dr := mk(a), mk(b), mk(c)
	p.Genesis = put(t, src, k[0], "genesis", "first").pin()
	second := put(t, src, k[0], p.Genesis, "two")
	tip := put(t, src, k[0], second.pin(), "three").pin()
	h, e := p.capture(ctx, src, tip)
	must(t, e)
	// Partial site followed by staging interruption.
	_, e = secondary.commit(ctx, "genesis", h.records[0])
	must(t, e)
	mb.set("azure-unlocked")
	if p.restore(ctx, secondary, h) == nil {
		t.Fatal("unlocked staging")
	}
	old, e := b.head(ctx)
	must(t, e)
	if old.pin() != p.Genesis {
		t.Fatal("advanced")
	}
	mb.set("recover")
	must(t, p.restore(ctx, secondary, h))
	ma.set("ledger-outage")
	if _, e = p.capture(ctx, src, tip); e == nil {
		t.Fatal("lost ledger")
	}
	h2, e := p.capture(ctx, secondary, tip)
	must(t, e)
	must(t, p.restore(ctx, dr, h2))
	must(t, p.restore(ctx, dr, h2))
	h3, e := p.capture(ctx, dr, tip)
	must(t, e)
	for i := range h3.records {
		if !bytes.Equal(h3.records[i], h.records[i]) {
			t.Fatal("different bytes")
		}
	}
	for _, fault := range strings.Fields("governance wrong-version missing-checksum corrupt ledger-outage azure-outage azure-unlocked azure-short azure-corrupt azure-wrong-version b2-lock-outage b2-short b2-governance b2-version b2-denied b2-missing b2-corrupt") {
		mc.set(fault)
		if _, e = p.capture(ctx, dr, tip); e == nil {
			t.Fatal(fault)
		}
	}
	mc.set("")
	if _, e = p.capture(ctx, dr, second.pin()); e == nil {
		t.Fatal("older tip")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if p.restore(cancelled, dr, h) == nil {
		t.Fatal("cancel")
	}
	local, _, _ := setup(t)
	if p.restore(ctx, local, h) == nil {
		t.Fatal("downgrade")
	}
}
func TestRecoveryConcurrentFork(t *testing.T) {
	path := dir(t)
	policy := hash([]byte("test"))
	f, e := privateDir(path)
	must(t, e)
	must(t, createOnce(f, "policy", []byte(policy), false))
	must(t, createOnce(f, "signing.seed", make([]byte, 32), false))
	f.Close()
	var wg sync.WaitGroup
	winners := make(chan int, 24)
	for i := range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d, e := privateDir(path)
			if e != nil {
				t.Error(e)
				return
			}
			defer d.Close()
			h := history{pins: []string{"genesis", "1:" + policy, fmt.Sprintf("2:%064x", i)}}
			if advance(d, policy, h) == nil {
				winners <- i
			}
		}()
	}
	wg.Wait()
	if len(winners) != 1 {
		t.Fatal("fork winners", len(winners))
	}
	must(t, os.Remove(path+"/"+anchorName(1)))
	f, e = privateDir(path)
	must(t, e)
	defer f.Close()
	if advance(f, policy, history{pins: []string{"genesis", "1:" + policy, fmt.Sprintf("2:%064x", <-winners)}}) == nil {
		t.Fatal("gap")
	}
}
func FuzzRecovery(f *testing.F) {
	f.Add([]byte("{}"))
	f.Add([]byte("null"))
	f.Add(canonical(challenge{Tip: "genesis", Action: "restore"}))
	f.Fuzz(func(t *testing.T, b []byte) {
		var q challenge
		if decode(b, &q) == nil && !bytes.Equal(canonical(q), b) {
			t.Fatal("noncanonical")
		}
		var ev evidence
		if decode(b, &ev) == nil && q.approved(drPolicy{}, ev, 0) {
			t.Fatal("approval without keys")
		}
	})
}

func TestRecoveryDomains(t *testing.T) {
	p, _ := makePolicy(t)
	p.Mode = "multi"
	p.Sites = nil
	for i, region := range []string{"us-east-1", "us-west-2", "eu-west-1"} {
		p.Sites = append(p.Sites, []string{fmt.Sprintf("vault-%d", i), fmt.Sprintf("%012d", i+1), fmt.Sprintf("arn:aws:dynamodb:%s:%012d:table/ledger", region, i+4), fmt.Sprintf("vault%d", i), "records", "us-west-004", fmt.Sprintf("b2-%d", i)})
	}
	if !p.valid() {
		t.Fatal("isolated")
	}
	for _, i := range []int{0, 1, 2, 3, 6} {
		v := p.Sites[2][i]
		p.Sites[2][i] = p.Sites[0][i]
		if p.valid() {
			t.Fatal("shared resource", i)
		}
		p.Sites[2][i] = v
	}
	p.Sites[2][1] = "000000000004"
	if p.valid() {
		t.Fatal("object account shares another ledger")
	}
}
