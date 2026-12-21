// Copyright 2026 Protocol-X.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestApproval(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	manifest := hash([]byte("image"))
	plan := imageApproval{manifest, sampleGuest(t), 1200}
	reviewer := hex.EncodeToString(pub)
	sign := func(p imageApproval) []byte {
		b, e := json.Marshal(signedApproval{p, ed25519.Sign(key, message("appliance-approval", p))})
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	good := sign(plan)
	if v, e := approved(good, manifest, reviewer, 1000); e != nil || v != plan.Target {
		t.Fatal(e)
	}
	if _, e = approved(good, hash(nil), reviewer, 1000); e == nil {
		t.Fatal("manifest substitution")
	}
	if _, e = approved(good, manifest, hash(nil), 1000); e == nil {
		t.Fatal("reviewer substitution")
	}
	if _, e = approved(good, manifest, reviewer, 1200); e == nil {
		t.Fatal("expired approval")
	}
	var changed signedApproval
	if json.Unmarshal(good, &changed) != nil {
		t.Fatal("decode")
	}
	changed.Plan.Target.Launch = changed.Plan.Target.IDKey
	forged, _ := json.Marshal(changed)
	if _, e = approved(forged, manifest, reviewer, 1000); e == nil {
		t.Fatal("substituted launch")
	}
}

func TestStageExclusive(t *testing.T) {
	path := t.TempDir()
	if e := stage(path, bundle{Auth: []byte("fixture")}); e != nil {
		t.Fatal(e)
	}
	f := filepath.Join(path, "auth")
	info, e := os.Stat(f)
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("permissions")
	}
	if e = stage(path, bundle{}); e == nil {
		t.Fatal("accepted overwrite")
	}
	data, e := os.ReadFile(f)
	if e != nil || string(data) != "fixture" {
		t.Fatal("changed")
	}
}

func TestProvisioningSession(t *testing.T) {
	public, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	c := Council{
		Primary:    Node{Cluster: 100, CA: hash([]byte("primary")), Endpoints: []string{"https://p1.example:443", "https://p2.example:443", "https://p3.example:443"}},
		Spare:      Node{Cluster: 101, CA: hash([]byte("spare")), Endpoints: []string{"https://s1.example:443", "https://s2.example:443", "https://s3.example:443"}},
		Clients:    []string{hash([]byte("client1")), hash([]byte("client2"))},
		Custodians: []string{hash([]byte("a")), hash([]byte("b")), hash([]byte("c"))},
	}
	var s Shield
	for i := range 4 {
		platform, _, _ := signedFixture(t)
		platform.Qualified = "000b" + hash([]byte(fmt.Sprintf("platform:%d", i)))
		c.Platforms = append(c.Platforms, platform)
		c.Hardware = append(c.Hardware, platform.Witness)
		c.Mirrors = append(c.Mirrors, Node{Cluster: uint64(i + 1), CA: hash([]byte(platform.Witness))})
		candidate := sampleGuest(t)
		candidate.Witness = platform.Witness
		s.Guests = append(s.Guests, candidate)
	}
	target := s.Guests[0]
	policy := bootPolicy{hex.EncodeToString(public), target.Witness}
	shield, _ := json.Marshal(s)
	c.Shield = hash(shield)
	council, _ := json.Marshal(c)
	b := bundle{append(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)...), bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32), council, shield}
	payload, _ := json.Marshal(b)
	if !b.valid(target.Witness) || !targetMatches(shield, target) {
		t.Fatal("bad fixture")
	}
	changed := target
	changed.Instance = target.VCEK
	if targetMatches(shield, changed) {
		t.Fatal("unexpected guest identity")
	}
	chain, e := laboratoryChain(target)
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"approved", "different-launch", "different-caller", "malformed-bundle", "install-failed"} {
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			deadline := time.Now().Add(5 * time.Second)
			client.SetDeadline(deadline)
			server.SetDeadline(deadline)
			calls := make(chan bool, 1)
			path := t.TempDir()
			reference := target
			if name == "different-launch" {
				reference.Launch = fmt.Sprintf("%096x", 13)
			}
			go func() {
				installed := false
				defer func() { server.Close(); calls <- installed }()
				_ = provision(server, policy, func(data [64]byte) ([]byte, error) { return laboratoryReport(reference, data, nil) }, func(bundle bundle) error {
					installed = true
					if name == "install-failed" {
						return errClosed
					}
					return stage(path, bundle)
				})
			}()
			requestKey := key
			if name == "different-caller" {
				_, requestKey, _ = ed25519.GenerateKey(rand.Reader)
			}
			request := payload
			if name == "malformed-bundle" {
				request = []byte("{}")
			}
			response, e := clientExchange(client, target, digestJSON(policy), requestKey, request, func(g Guest, raw []byte, data [64]byte) bool {
				return fixtureCheck(g, raw, data, chain) == nil
			})
			client.Close()
			installed := <-calls
			if name == "approved" {
				got, readErr := os.ReadFile(filepath.Join(path, "storage.key"))
				if e != nil || !installed || string(response) != "staged" || readErr != nil || !bytes.Equal(got, b.Storage) {
					t.Fatal("provisioning failed", e, readErr)
				}
			} else if e == nil || len(response) != 0 || installed != (name == "install-failed") {
				t.Fatal("unexpected delivery or acknowledgement")
			}
		})
	}
}

func TestLaunchMismatchEvidence(t *testing.T) {
	target := sampleGuest(t)
	chain, e := laboratoryChain(target)
	if e != nil {
		t.Fatal(e)
	}
	data := [64]byte{5}
	verified := func(g Guest, raw []byte, challenge [64]byte) bool {
		return fixtureCheck(g, raw, challenge, chain) == nil
	}
	changed := target
	changed.Launch = fmt.Sprintf("%096x", 12)
	matching, e := laboratoryReport(target, data, nil)
	if e != nil || checkLaunch(target, matching, data, verified) != nil {
		t.Fatal("valid report", e)
	}
	report, e := laboratoryReport(changed, data, nil)
	if e != nil || checkLaunch(target, report, data, verified) != errLaunchMismatch {
		t.Fatal("signed mismatch", e)
	}
	if checkLaunch(target, report, [64]byte{6}, verified) != errClosed {
		t.Fatal("stale report classified as evidence")
	}
	report[700] ^= 1
	if checkLaunch(target, report, data, verified) != errClosed {
		t.Fatal("corrupt report classified as evidence")
	}
	if checkLaunch(target, nil, data, verified) != errClosed {
		t.Fatal("missing report classified as evidence")
	}
}

func TestInventoryApprovalIsSeparate(t *testing.T) {
	public, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	manifest := hash([]byte("launch"))
	target := sampleGuest(t)
	target.Instance = ""
	plan := imageApproval{manifest, target, 1500}
	signed := signedApproval{plan, ed25519.Sign(key, message("appliance-inventory", plan))}
	raw, _ := json.Marshal(signed)
	reviewer := hex.EncodeToString(public)
	if got, e := approvedMode(raw, manifest, reviewer, 1400, true); e != nil || got != target {
		t.Fatal("inventory approval", e)
	}
	if _, e = approved(raw, manifest, reviewer, 1400); e == nil {
		t.Fatal("inventory approved secret release")
	}
	signed.Signature = ed25519.Sign(key, message("appliance-approval", plan))
	raw, _ = json.Marshal(signed)
	if _, e = approvedMode(raw, manifest, reviewer, 1400, true); e == nil {
		t.Fatal("wrong signature domain")
	}
}

func TestInventoryStopsBeforeProvisioning(t *testing.T) {
	target := sampleGuest(t)
	provisional := target
	provisional.Instance = ""
	chain, e := laboratoryChain(target)
	if e != nil {
		t.Fatal(e)
	}
	verify := func(g Guest, report []byte, data [64]byte) bool { return fixtureCheck(g, report, data, chain) == nil }
	public, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	boot := bootPolicy{hex.EncodeToString(public), target.Witness}
	for _, mode := range []string{"match", "wrong-launch", "wrong-chip", "stale"} {
		t.Run(mode, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			deadline := time.Now().Add(3 * time.Second)
			client.SetDeadline(deadline)
			server.SetDeadline(deadline)
			installed := make(chan bool, 1)
			reported := target
			if mode == "wrong-launch" {
				reported.Launch = target.IDKey
			}
			if mode == "wrong-chip" {
				reported.Chip = target.Chip[:126] + "ff"
			}
			go func() {
				called := false
				defer func() { server.Close(); installed <- called }()
				_ = provision(server, boot, func(data [64]byte) ([]byte, error) {
					if mode == "stale" {
						data[0] ^= 1
					}
					return laboratoryReport(reported, data, nil)
				}, func(bundle) error { called = true; return errClosed })
			}()
			var observed Guest
			_, _ = clientExchange(client, provisional, digestJSON(boot), nil, nil, func(g Guest, raw []byte, data [64]byte) bool {
				observed, _ = verifyInventory(g, raw, data, verify)
				return false
			})
			client.Close()
			if <-installed {
				t.Fatal("inventory wrote provisioning data")
			}
			if mode == "match" && observed != target {
				t.Fatal("missing authenticated instance")
			}
			if mode != "match" && observed.Instance != "" {
				t.Fatal("unverified instance")
			}
		})
	}
}
