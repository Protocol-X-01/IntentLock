// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"crypto/x509"
	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/client"
	"github.com/google/go-sev-guest/kds"
	pb "github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/validate"
	"github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Guest struct {
	Witness, Product, Chip, Instance, Launch, IDKey, VCEK string
	MinSVN                                                uint32
	MinTCB                                                uint64
	MinBuild                                              uint8
	MinVersion                                            uint16
}
type Shield struct {
	Guests []Guest
	Roles  map[string]string
}

func exactBytes(v string, n int) bool { return validHex(v, n) && v != strings.Repeat("0", 2*n) }
func (g Guest) valid() bool {
	tcb := kds.DecomposeTCBVersion(kds.TCBVersion(g.MinTCB))
	return (g.Product == "Milan" || g.Product == "Genoa" || g.Product == "Turin") && parsePoint(g.Witness) != nil && exactBytes(g.Chip, 64) && exactBytes(g.Instance, 32) && exactBytes(g.Launch, 48) && exactBytes(g.IDKey, 48) && nonzero(g.VCEK) && g.MinSVN > 0 && g.MinBuild > 0 && g.MinVersion >= 0x100 && tcb.BlSpl > 0 && tcb.SnpSpl > 0 && tcb.UcodeSpl > 0
}
func (c Council) shield(path string) (Shield, error) {
	var s Shield
	raw, e := readPrivate(path, 65536)
	if e != nil || hash(raw) != c.Shield || !canonical(raw, &s) || len(s.Guests) != len(c.Platforms) || len(s.Guests) < 4 || len(s.Roles) != 12 {
		return s, errClosed
	}
	used := map[string]bool{}
	for _, p := range c.Custodians {
		used[p] = true
	}
	for _, g := range s.Guests {
		if _, ok := c.platform(g.Witness); !ok || !g.valid() {
			return s, errClosed
		}
		for _, v := range []string{g.Witness, g.Chip, g.Instance, g.VCEK} {
			if used[v] {
				return s, errClosed
			}
			used[v] = true
		}
	}
	for _, role := range []string{"broker", "observer", "transfer", "identity", "consent", "seal", "inspect", "candidate", "lock", "join", "commit", "init"} {
		k := s.Roles[role]
		if !nonzero(k) || used[k] {
			return s, errClosed
		}
		used[k] = true
	}
	return s, nil
}
func (s Shield) guest(pub string) (Guest, error) {
	for _, g := range s.Guests {
		if g.Witness == pub {
			return g, nil
		}
	}
	return Guest{}, errClosed
}
func hardwareReport(data [64]byte) ([]byte, error) {
	const dev = "/dev/sev-guest"
	fi, e := os.Lstat(dev)
	if e != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return nil, errClosed
	}
	var d client.LinuxDevice
	if d.Open(dev) != nil {
		return nil, errClosed
	}
	defer d.Close()
	return client.GetRawReportAtVmpl(&d, data, 0)
}

type offlineCRL []byte

func (o offlineCRL) Get(string) ([]byte, error) { return o, nil }
func verifyHardware(g Guest, raw []byte, data [64]byte) bool {
	if len(raw) != abi.ReportSize || !g.valid() {
		return false
	}
	dir := os.Getenv("IL18_ENDORSEMENTS")
	if !absolute(dir) {
		return false
	}
	cert, e := readPrivate(filepath.Join(dir, g.VCEK+".der"), 16384)
	if e != nil || hash(cert) != g.VCEK {
		return false
	}
	crl, e := readPrivate(filepath.Join(dir, g.Product+".crl"), 1<<20)
	if e != nil {
		return false
	}
	root, e := trust.GetDefaultRootCerts(g.Product)
	if e != nil {
		return false
	}
	now := time.Now()
	list, e := x509.ParseRevocationList(crl)
	if e != nil || now.Before(list.ThisUpdate) || !now.Before(list.NextUpdate) || list.CheckSignatureFrom(root.ProductCerts.Ark) != nil {
		return false
	}
	opts := &verify.Options{Now: now, DisableCertFetching: true, CheckRevocations: true, Getter: offlineCRL(crl), TrustedRoots: map[string][]*trust.AMDRootCerts{g.Product: {root}}}
	return checkReport(g, raw, data, cert, opts) == nil
}
func checkReport(g Guest, raw []byte, data [64]byte, cert []byte, opts *verify.Options) error {
	if len(raw) != abi.ReportSize || !g.valid() || abi.ValidateReportFormat(raw) != nil {
		return errClosed
	}
	r, e := abi.ReportToProto(raw)
	if e != nil || r.Version < 3 || r.Version > 5 || r.SignerInfo != 0 || !bytes.Equal(r.ReportData, data[:]) || kds.ProductLineFromFms(r.Cpuid1EaxFms) != g.Product {
		return errClosed
	}
	a := &pb.Attestation{Report: r, CertificateChain: &pb.CertificateChain{VcekCert: cert}}
	if e = verify.SnpAttestation(a, opts); e != nil {
		return e
	}
	return claims(g, a, data)
}
func claims(g Guest, a *pb.Attestation, data [64]byte) error {
	info, e := abi.ParseSnpPlatformInfo(a.Report.PlatformInfo)
	if e != nil || !info.AliasCheckComplete || info.SMTEnabled || info.TIOEnabled {
		return errClosed
	}
	zero := 0
	min := kds.DecomposeTCBVersion(kds.TCBVersion(g.MinTCB))
	return validate.SnpAttestation(a, &validate.Options{VMPL: &zero, ReportData: data[:], ChipID: unhex(g.Chip), ReportID: unhex(g.Instance), Measurement: unhex(g.Launch), RequireIDBlock: true, TrustedIDKeyHashes: [][]byte{unhex(g.IDKey)}, MinimumGuestSvn: g.MinSVN, MinimumBuild: g.MinBuild, MinimumVersion: g.MinVersion, MinimumTCB: min, MinimumLaunchTCB: min, GuestPolicy: abi.SnpPolicy{ABIMajor: 1, SingleSocket: true}})
}
