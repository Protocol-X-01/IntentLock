// Copyright 2026 Protocol-X. Synthetic attestation keys for verifier tests only.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	t "github.com/google/go-tpm/legacy/tpm2"
	"testing"
)

func testKey(tb testing.TB) (string, *ecdsa.PrivateKey) {
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		tb.Fatal(e)
	}
	return hex.EncodeToString(elliptic.MarshalCompressed(k.Curve, k.X, k.Y)), k
}
func signedFixture(tb testing.TB) (Platform, []byte, func(func(*t.AttestationData), bool) []byte) {
	w, sk := testKey(tb)
	ak, priv := testKey(tb)
	h := hash([]byte("approved"))
	msg := []byte("unique authenticated transaction")
	p := Platform{Witness: w, AK: ak, Qualified: "000b" + h, Firmware: 9, PCR0: h, PCR2: h, PCR4: h, PCR11: h, IMAPrefix: h, Executable: h}
	sign := func(k *ecdsa.PrivateKey, b []byte) []byte {
		dig := sha256.Sum256(b)
		v, e := ecdsa.SignASN1(rand.Reader, k, dig[:])
		if e != nil {
			tb.Fatal(e)
		}
		return v
	}
	sig := sign(sk, msg)
	return p, msg, func(change func(*t.AttestationData), trail bool) []byte {
		a := t.AttestationData{Magic: 0xff544347, Type: t.TagAttestQuote, QualifiedSigner: t.Name{Digest: &t.HashValue{Alg: t.AlgSHA256, Value: unhex(h)}}, ExtraData: quoteInput(w, msg, sig), FirmwareVersion: 9, ClockInfo: t.ClockInfo{Safe: 1}, AttestedQuoteInfo: &t.QuoteInfo{PCRSelection: selected, PCRDigest: p.digest()}}
		if change != nil {
			change(&a)
		}
		raw, e := a.Encode()
		if e != nil {
			tb.Fatal(e)
		}
		if trail {
			raw = append(raw, 0)
		}
		b, _ := json.Marshal(evidence{sig, raw, sign(priv, raw)})
		return b
	}
}
func TestRejectAuthenticatedWrongState(tb *testing.T) {
	p, msg, makeQuote := signedFixture(tb)
	good := makeQuote(nil, false)
	if !p.check(msg, good) {
		tb.Fatal("valid quote")
	}
	if p.check(msg, makeQuote(nil, true)) || p.check([]byte("other"), good) {
		tb.Fatal("trailing data or replay")
	}
	for _, bad := range []func(*t.AttestationData){
		func(a *t.AttestationData) { a.ClockInfo.Safe = 0 },
		func(a *t.AttestationData) { a.FirmwareVersion++ },
		func(a *t.AttestationData) { a.Magic = 0 },
		func(a *t.AttestationData) { a.ExtraData[0] ^= 1 },
		func(a *t.AttestationData) { a.QualifiedSigner.Digest.Value[3] ^= 1 },
		func(a *t.AttestationData) { a.AttestedQuoteInfo.PCRDigest[4] ^= 1 },
		func(a *t.AttestationData) { a.AttestedQuoteInfo.PCRSelection.PCRs = []int{0, 2, 4, 7, 11} },
		func(a *t.AttestationData) { a.AttestedQuoteInfo.PCRSelection.Hash = t.AlgSHA1 },
	} {
		if p.check(msg, makeQuote(bad, false)) {
			tb.Fatal("accepted mismatched signed quote")
		}
	}
	for _, bad := range []func(*Platform){
		func(v *Platform) { v.AK = v.Witness }, func(v *Platform) { v.PCR0 = hash(nil) }, func(v *Platform) { v.PCR2 = hash(nil) }, func(v *Platform) { v.PCR4 = hash(nil) }, func(v *Platform) { v.PCR11 = hash(nil) },
		func(v *Platform) { v.SecureTail = []string{hash(nil)} }, func(v *Platform) { v.IMAPrefix = hash(nil) }, func(v *Platform) { v.Executable = hash(nil) }, func(v *Platform) { v.IMATail = []string{hash(nil)} },
	} {
		v := p
		bad(&v)
		if v.check(msg, good) {
			tb.Fatal("accepted changed reference")
		}
	}
}
func FuzzAttestedReply(f *testing.F) {
	p, msg, makeQuote := signedFixture(f)
	f.Add(makeQuote(nil, false))
	f.Add([]byte("null"))
	f.Fuzz(func(tb *testing.T, b []byte) {
		if len(b) > 2048 {
			return
		}
		if p.check(msg, b) && p.check([]byte("new request"), b) {
			tb.Fatal("accepted replay")
		}
	})
}
