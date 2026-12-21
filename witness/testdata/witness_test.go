// Copyright 2026 Protocol-X.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func sampleWitness() (witnessLedger, challenge) {
	root := hash([]byte("root"))
	key := "/il16/consent/" + root
	return witnessLedger{Root: root, Roster: root, Data: image{policyKey: root}}, challenge{root, root, hash(nil), txn(exact(policyKey, root)+absent(key), "put "+key+" stopped", key), 0, false}
}
func TestCreateOnce(t *testing.T) {
	s, q := sampleWitness()
	for _, role := range []string{"observer", "broker", "identity", "seal", "transfer", "other"} {
		if _, e := applyWitness(role, q, &s); e == nil {
			t.Fatal(role)
		}
	}
	if ok, e := applyWitness("consent", q, &s); !ok || e != nil {
		t.Fatal("create")
	}
	if _, e := applyWitness("consent", q, &s); e == nil {
		t.Fatal("repeat")
	}
	s, q = sampleWitness()
	s.Locked = hash(nil)
	if _, e := applyWitness("consent", q, &s); e == nil {
		t.Fatal("locked")
	}
	s, q = sampleWitness()
	s.Data[sealKey] = hash(nil)
	if _, e := applyWitness("consent", q, &s); e == nil {
		t.Fatal("sealed")
	}
}
func TestProofBinding(t *testing.T) {
	_, q := sampleWitness()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	pub := hex.EncodeToString(elliptic.MarshalCompressed(k.Curve, k.X, k.Y))
	h := sha256.Sum256(witnessProof(q, nil))
	sig, e := ecdsa.SignASN1(rand.Reader, k, h[:])
	if e != nil || !verifyTPM(pub, witnessProof(q, nil), sig) {
		t.Fatal("signature")
	}
	for _, mutate := range []func(*challenge){
		func(x *challenge) { x.Index++ }, func(x *challenge) { x.Root = hash(nil) }, func(x *challenge) { x.Roster = hash(nil) }, func(x *challenge) { x.Body += " " }, func(x *challenge) { x.Scan = true }, func(x *challenge) { x.Nonce = x.Root },
	} {
		v := q
		mutate(&v)
		if verifyTPM(pub, witnessProof(v, nil), sig) {
			t.Fatal("replay")
		}
	}
	if verifyTPM(pub, witnessProof(q, image{}), sig) || verifyTPM(pub, message("lock", q), sig) {
		t.Fatal("domain")
	}
}
func TestRenewalBinding(t *testing.T) {
	a := KeyChange{hash(nil), hash(nil), hash(nil), "key", 1, 10, 20}
	b := a
	b.Issued++
	b.Expires++
	if a.binding() != b.binding() {
		t.Fatal("renewal fork")
	}
	b.Index++
	if a.binding() == b.binding() {
		t.Fatal("slot collision")
	}
}
func FuzzWriteOnce(f *testing.F) {
	_, q := sampleWitness()
	f.Add(q.Body)
	f.Add("")
	f.Add(q.Body + "del /il16/meta/policy")
	f.Fuzz(func(t *testing.T, body string) {
		s, v := sampleWitness()
		v.Body = body
		prior := digestJSON(s)
		ok, e := applyWitness("consent", v, &s)
		if e != nil && digestJSON(s) != prior {
			t.Fatal("mutated refusal")
		}
		if ok {
			if len(s.Data) != 2 || s.Data[policyKey] != s.Root {
				t.Fatal("mutation")
			}
			if _, e = applyWitness("consent", v, &s); e == nil {
				t.Fatal("overwrite")
			}
		}
	})
}
