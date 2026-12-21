// Copyright 2026 Protocol-X. Supplemental release boundary tests.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRejectAlternateTrust(t *testing.T) {
	g := sampleGuest(t)
	certs, e := laboratoryChain(g)
	if e != nil {
		t.Fatal(e)
	}
	data := [64]byte{42}
	raw, e := laboratoryReport(g, data, nil)
	if e != nil || fixtureCheck(g, raw, data, certs) != nil {
		t.Fatal("lab control")
	}
	now := time.Now()
	root, e := trust.GetDefaultRootCerts(g.Product)
	if e != nil {
		t.Fatal(e)
	}
	opts := &verify.Options{Now: now, DisableCertFetching: true, TrustedRoots: map[string][]*trust.AMDRootCerts{g.Product: {root}}}
	if checkReport(g, raw, data, certs.Vcek.Raw, opts) == nil {
		t.Fatal("untrusted signing hierarchy")
	}
	dir := t.TempDir()
	t.Setenv("IL18_ENDORSEMENTS", dir)
	g.VCEK = hash(certs.Vcek.Raw)
	if os.WriteFile(filepath.Join(dir, g.VCEK+".der"), certs.Vcek.Raw, 0600) != nil {
		t.Fatal("fixture write")
	}
	for _, offset := range []time.Duration{0, 24 * time.Hour, -24 * time.Hour} {
		at := now.Add(offset)
		crl, e := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(22), ThisUpdate: at.Add(-time.Hour), NextUpdate: at.Add(time.Hour)}, certs.Ark, certs.Keys.Ark)
		if e != nil {
			t.Fatal(e)
		}
		if os.WriteFile(filepath.Join(dir, "Milan.crl"), crl, 0600) != nil {
			t.Fatal("fixture write")
		}
		if verifyHardware(g, raw, data) {
			t.Fatal("substituted CRL")
		}
	}
}

func FuzzFrame(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 1})
	f.Add([]byte{255, 255, 255, 255})
	f.Add([]byte{0, 0, 0, 2, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 65536 {
			return
		}
		reader := bytes.NewReader(b)
		got, e := readFrame(reader, 4096)
		var n uint32
		if len(b) >= 4 {
			n = binary.BigEndian.Uint32(b)
		}
		valid := n > 0 && n <= 4096 && int(n)+4 <= len(b)
		if (e == nil) != valid {
			t.Fatal("incorrect length handling")
		}
		if !valid {
			return
		}
		var out bytes.Buffer
		if sendFrame(&out, got) != nil || !bytes.Equal(out.Bytes(), b[:n+4]) || reader.Len() != len(b)-int(n)-4 {
			t.Fatal("changed frame boundary")
		}
	})
}
