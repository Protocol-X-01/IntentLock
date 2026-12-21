// Copyright 2026 Protocol-X.
package main

import (
	"testing"

	pb "github.com/google/go-sev-guest/proto/sevsnp"
)

func TestSignedAuthorKey(t *testing.T) {
	target := sampleGuest(t)
	chain, e := laboratoryChain(target)
	if e != nil {
		t.Fatal(e)
	}
	nonce := [64]byte{42}
	report, e := laboratoryReport(target, nonce, nil)
	if e != nil || fixtureCheck(target, report, nonce, chain) != nil {
		t.Fatal("authorized launch keys rejected", e)
	}
	for _, change := range []func(*pb.Report){
		func(r *pb.Report) { r.AuthorKeyDigest[0] ^= 1 },
		func(r *pb.Report) { r.IdKeyDigest[0] ^= 1 },
		func(r *pb.Report) { r.SignerInfo = 0 },
		func(r *pb.Report) { r.SignerInfo = 3 },
	} {
		report, e = laboratoryReport(target, nonce, change)
		if e != nil || fixtureCheck(target, report, nonce, chain) == nil {
			t.Fatal("unexpected launch key acceptance", e)
		}
	}
}
