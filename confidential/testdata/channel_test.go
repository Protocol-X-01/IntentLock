// Copyright 2026 Protocol-X. Lab tests only.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/testdata"
	"github.com/google/go-sev-guest/verify/trust"
)

func TestRecordedVendorReport(t *testing.T) {
	cert, e := x509.ParseCertificate(testdata.VcekBytes)
	if e != nil {
		t.Fatal(e)
	}
	b := bytes.Clone(testdata.AttestationBytes)
	if e = verify.SnpReportSignature(b, cert); e != nil {
		t.Fatal(e)
	}
	root, e := trust.GetDefaultRootCerts("Milan")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = cert.Verify(*root.X509Options(cert.NotBefore.Add(time.Hour), abi.VcekReportSigner)); e != nil {
		t.Fatal(e)
	}
	b[80] ^= 1
	if verify.SnpReportSignature(b, cert) == nil {
		t.Fatal("changed signed report accepted")
	}
}
func TestOfflineRevocation(t *testing.T) {
	g := sampleGuest(t)
	s, e := laboratoryChain(g)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	for _, revoked := range []bool{true, false} {
		list := &x509.RevocationList{Number: big.NewInt(3), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}
		if revoked {
			list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: s.Ask.SerialNumber, RevocationTime: now.Add(-time.Minute)}}
		}
		der, e := x509.CreateRevocationList(rand.Reader, list, s.Ark, s.Keys.Ark)
		if e != nil {
			t.Fatal(e)
		}
		root := trust.AMDRootCertsProduct("Milan")
		root.ProductCerts = &trust.ProductCerts{Ark: s.Ark, Ask: s.Ask}
		_, e = verify.GetCrlAndCheckRoot(root, &verify.Options{Now: now, Getter: offlineCRL(der)})
		if (e != nil) != revoked {
			t.Fatal(revoked, e)
		}
	}
}
func TestChannel(t *testing.T) {
	g := sampleGuest(t)
	pub, k, _ := ed25519.GenerateKey(rand.Reader)
	s := Shield{Roles: map[string]string{"broker": hex.EncodeToString(pub)}}
	payload := []byte("protected-operation")
	reply := []byte("witness-secret")
	var captured []byte
	for _, mode := range []string{"normal", "replay", "wrong-council", "wrong-witness", "role", "no-report", "reject"} {
		t.Run(mode, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			deadline := time.Now().Add(3 * time.Second)
			a.SetDeadline(deadline)
			b.SetDeadline(deadline)
			key := k
			root := hash(nil)
			w := g.Witness
			if mode == "role" {
				_, key, _ = ed25519.GenerateKey(rand.Reader)
			}
			if mode == "wrong-council" {
				root = hash(payload)
			}
			if mode == "wrong-witness" {
				w = hash(payload)
			}
			done := make(chan bool, 1)
			go func() {
				invoked := false
				defer func() { b.Close(); done <- invoked }()
				serverExchange(b, s, root, w, func(data [64]byte) ([]byte, error) {
					if mode == "no-report" {
						return nil, errClosed
					}
					if mode == "replay" {
						return captured, nil
					}
					if mode == "normal" {
						captured = bytes.Clone(data[:])
					}
					return data[:], nil
				}, func(role string, v []byte) ([]byte, error) {
					invoked = true
					if role != "broker" || !bytes.Equal(v, payload) {
						return nil, errClosed
					}
					return bytes.Clone(reply), nil
				})
			}()
			answer, e := clientExchange(a, g, hash(nil), key, payload, func(_ Guest, b []byte, v [64]byte) bool { return mode != "reject" && bytes.Equal(b, v[:]) })
			a.Close()
			invoked := <-done
			if mode == "normal" {
				if e != nil || !invoked || !bytes.Equal(reply, answer) {
					t.Fatal("exchange", e)
				}
			} else if e == nil || invoked || len(answer) != 0 {
				t.Fatal("unexpected release")
			}
		})
	}
}
func TestEncryptedState(t *testing.T) {
	d := device{pub: hash(nil), storage: bytes.Repeat([]byte{3}, 32)}
	data := bytes.Repeat([]byte("known-marker"), 10)
	a, e := d.sealRecord(data)
	if e != nil {
		t.Fatal(e)
	}
	b, e := d.sealRecord(data)
	if e != nil || bytes.Equal(a, b) || bytes.Contains(a, data) {
		t.Fatal("record reuse")
	}
	path := filepath.Join(t.TempDir(), "state")
	if os.WriteFile(path, a, 0600) != nil {
		t.Fatal("write")
	}
	if v, _, e := d.readRecord(path); e != nil || !bytes.Equal(v, data) {
		t.Fatal("round trip")
	}
	d.pub = hash(data)
	if _, _, e := d.readRecord(path); e == nil {
		t.Fatal("moved record")
	}
	d.pub = hash(nil)
	a[12] ^= 1
	os.WriteFile(path, a, 0600)
	if _, _, e := d.readRecord(path); e == nil {
		t.Fatal("tamper")
	}
}
func FuzzSNPReport(f *testing.F) {
	g := sampleGuest(f)
	signer, e := laboratoryChain(g)
	if e != nil {
		f.Fatal(e)
	}
	data := [64]byte{3}
	good, e := laboratoryReport(g, data, nil)
	if e != nil {
		f.Fatal(e)
	}
	f.Add(good)
	f.Add([]byte{})
	f.Add(testdata.AttestationBytes)
	f.Fuzz(func(t *testing.T, b []byte) {
		if fixtureCheck(g, b, data, signer) == nil && fixtureCheck(g, b, [64]byte{4}, signer) == nil {
			t.Fatal("replay")
		}
	})
}
