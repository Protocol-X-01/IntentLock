// Copyright 2026 Protocol-X. Lab-only endorsement and signed synthetic reports.
package main

import (
	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	pb "github.com/google/go-sev-guest/proto/sevsnp"
	sevlab "github.com/google/go-sev-guest/testing"
	"github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"
	"time"
)

func laboratoryChain(g Guest) (*sevlab.AmdSigner, error) {
	at := time.Now().Add(-time.Hour)
	b := sevlab.AmdSignerBuilder{ProductName: "Milan-B0", CSPID: "lab", ArkCreationTime: at, AskCreationTime: at, AsvkCreationTime: at, VcekCreationTime: at, VlekCreationTime: at, TCB: kds.TCBVersion(g.MinTCB)}
	copy(b.HWID[:], unhex(g.Chip))
	b.VcekCustom.Extensions = sevlab.CustomExtensions(kds.DecomposeTCBVersion(b.TCB), b.HWID[:], "", "Milan-B0")
	return b.TestOnlyCertChain()
}
func laboratoryReport(g Guest, data [64]byte, mutate func(*pb.Report)) ([]byte, error) {
	b := sevlab.TestRawReportV3(data, abi.FmsToCpuid1Eax(0x19, 1, 1))
	r, e := abi.ReportToProto(b[:])
	if e != nil {
		return nil, e
	}
	r.GuestSvn = g.MinSVN
	r.Policy = abi.SnpPolicyToBytes(abi.SnpPolicy{ABIMajor: 1, SingleSocket: true})
	r.CurrentTcb = g.MinTCB
	r.LaunchTcb = g.MinTCB
	r.CommittedTcb = g.MinTCB
	r.ReportedTcb = g.MinTCB
	r.ChipId = unhex(g.Chip)
	r.ReportId = unhex(g.Instance)
	r.IdKeyDigest = unhex(g.IDKey)
	r.Measurement = unhex(g.Launch)
	r.PlatformInfo = 32
	r.CurrentBuild = 2
	r.CommittedBuild = 2
	r.CurrentMajor = 1
	r.CommittedMajor = 1
	if mutate != nil {
		mutate(r)
	}
	raw, e := abi.ReportToAbiBytes(r)
	if e != nil {
		return nil, e
	}
	signer := sevlab.AmdSigner{Keys: sevlab.DefaultAmdKeys()}
	x, y, e := signer.Sign(abi.SignedComponent(raw))
	if e != nil {
		return nil, e
	}
	return raw, abi.SetSignature(x, y, raw)
}
func fixtureCheck(g Guest, b []byte, data [64]byte, s *sevlab.AmdSigner) error {
	root := trust.AMDRootCertsProduct("Milan")
	root.ProductCerts = &trust.ProductCerts{Ark: s.Ark, Ask: s.Ask}
	return checkReport(g, b, data, s.Vcek.Raw, &verify.Options{Now: time.Now(), DisableCertFetching: true, TrustedRoots: map[string][]*trust.AMDRootCerts{"Milan": {root}}})
}
func labVerify(g Guest, b []byte, data [64]byte) bool {
	s, e := laboratoryChain(g)
	return e == nil && fixtureCheck(g, b, data, s) == nil
}
