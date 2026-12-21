// Copyright 2026 Protocol-X.
package main

import (
	"github.com/google/go-sev-guest/abi"
	pb "github.com/google/go-sev-guest/proto/sevsnp"
	"strings"
	"testing"
)

func sampleGuest(tb testing.TB) Guest {
	w, _ := testKey(tb)
	return Guest{w, "Milan", strings.Repeat("01", 64), strings.Repeat("02", 32), strings.Repeat("03", 48), strings.Repeat("04", 48), hash(nil), 1, 0x0101000000000101, 1, 256}
}
func TestSignedGuest(t *testing.T) {
	g := sampleGuest(t)
	s, e := laboratoryChain(g)
	if e != nil {
		t.Fatal(e)
	}
	nonce := [64]byte{1}
	good, e := laboratoryReport(g, nonce, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = fixtureCheck(g, good, nonce, s); e != nil {
		t.Fatal(e)
	}
	if verifyHardware(g, good, nonce) || fixtureCheck(g, good, [64]byte{}, s) == nil {
		t.Fatal("lab or stale evidence")
	}
	for _, change := range []func(*pb.Report){
		func(r *pb.Report) { r.Vmpl = 1 },
		func(r *pb.Report) { r.GuestSvn = 0 },
		func(r *pb.Report) { r.Measurement[0]++ },
		func(r *pb.Report) { r.IdKeyDigest[1]++ },
		func(r *pb.Report) { r.ReportId[3]++ },
		func(r *pb.Report) { r.ChipId[0]++ },
		func(r *pb.Report) { r.LaunchTcb = 0 },
		func(r *pb.Report) { r.CommittedBuild = 1 },
		func(r *pb.Report) { r.PlatformInfo = 0 },
		func(r *pb.Report) { r.PlatformInfo = 33 },
		func(r *pb.Report) { r.CurrentMajor = 0; r.CommittedMajor = 0 },
	} {
		raw, e := laboratoryReport(g, nonce, change)
		if e != nil || fixtureCheck(g, raw, nonce, s) == nil {
			t.Fatal("invalid signed claim", e)
		}
	}
	for _, p := range []abi.SnpPolicy{{Debug: true}, {MigrateMA: true}, {CXLAllowed: true}, {SMT: true}, {}} {
		p.ABIMajor = 1
		p.SingleSocket = p.Debug || p.MigrateMA || p.CXLAllowed || p.SMT
		raw, e := laboratoryReport(g, nonce, func(r *pb.Report) { r.Policy = abi.SnpPolicyToBytes(p) })
		if e != nil || fixtureCheck(g, raw, nonce, s) == nil {
			t.Fatal("unsafe policy", p, e)
		}
	}
	good[700] ^= 1
	if fixtureCheck(g, good, nonce, s) == nil {
		t.Fatal("tampered report")
	}
}
