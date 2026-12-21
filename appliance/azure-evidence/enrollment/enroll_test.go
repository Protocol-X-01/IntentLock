// Copyright 2026 Protocol-X. See LICENSE.
package enrollment

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"

	tpm "github.com/google/go-tpm/legacy/tpm2"
	m "github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpmutil"

	"intentlock/azure-evidence/testsupport/tpmfixture"
)

func TestEnrollSoftwareTPM(t *testing.T) {
	conn := tpmfixture.Open(t)
	c := Credentials{Witness: [32]byte{10}, AK: [32]byte{11}, Ledger: [32]byte{12}}
	nonce := [32]byte{99}
	measurement := [32]byte{6}
	composite := sha256.New()
	for _, index := range selection.PCRs {
		if err := tpm.PCRExtend(conn, tpmutil.Handle(index), tpm.AlgSHA256, measurement[:], ""); err != nil {
			t.Fatal(err)
		}
		expected := sha256.Sum256(append(make([]byte, 32), measurement[:]...))
		observed, err := tpm.ReadPCR(conn, index, tpm.AlgSHA256)
		if err != nil || !bytes.Equal(observed, expected[:]) {
			t.Fatalf("unexpected PCR %d fixture measurement: %v", index, err)
		}
		composite.Write(expected[:])
	}
	pcr := [32]byte(composite.Sum(nil))
	receipt, err := Enroll(conn, pcr, nonce, c)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := pcrPolicy(conn, pcr)
	if err != nil {
		t.Fatal(err)
	}
	id, err := Verify(receipt, nonce, [32]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	t.Run("receipt binds verifier nonce, public areas and creation", func(t *testing.T) {
		if _, err := Verify(receipt, [32]byte{1}, [32]byte(policy)); err == nil {
			t.Fatal("reused receipt accepted under a fresh challenge")
		}
		if _, err := Verify(receipt, nonce, [32]byte{1}); err == nil {
			t.Fatal("reused receipt accepted against a changed policy")
		}
		for _, field := range []func(*Receipt) *[]byte{
			func(r *Receipt) *[]byte { return &r.WitnessPublic },
			func(r *Receipt) *[]byte { return &r.AKPublic },
			func(r *Receipt) *[]byte { return &r.AKQualified },
			func(r *Receipt) *[]byte { return &r.CreationData },
			func(r *Receipt) *[]byte { return &r.Certification },
			func(r *Receipt) *[]byte { return &r.Signature },
		} {
			changed := receipt
			p := field(&changed)
			*p = bytes.Clone(*p)
			(*p)[len(*p)-1] ^= 1
			if _, err := Verify(changed, nonce, [32]byte(policy)); err == nil {
				t.Fatal("changed receipt accepted")
			}
		}
	})
	t.Run("wrong inputs leave the enrolled identity unchanged", func(t *testing.T) {
		for _, bad := range []Credentials{
			{Witness: [32]byte{90}, AK: c.AK, Ledger: c.Ledger},
			{Witness: c.Witness, AK: [32]byte{91}, Ledger: c.Ledger},
			{Witness: c.Witness, AK: c.AK, Ledger: [32]byte{92}},
		} {
			if _, err := Enroll(conn, pcr, nonce, bad); err == nil {
				t.Fatal("changed authorization accepted")
			}
		}
		if _, err := Enroll(conn, [32]byte{2}, nonce, c); err == nil {
			t.Fatal("changed PCR policy accepted")
		}
	})
	t.Run("signing requires measured PCR state and password", func(t *testing.T) {
		input := sha256.Sum256([]byte("disposable enrollment test"))
		scheme := &tpm.SigScheme{Alg: tpm.AlgECDSA, Hash: tpm.AlgSHA256}
		if _, err := tpm.Sign(conn, witnessHandle, string(c.Witness[:]), input[:], nil, scheme); err == nil {
			t.Fatal("password-only signing succeeded")
		}
		sign := func(secret [32]byte) error {
			s, _, err := tpm.StartAuthSession(conn, tpm.HandleNull, tpm.HandleNull, nonce[:], nil, tpm.SessionPolicy, tpm.AlgNull, tpm.AlgSHA256)
			if err != nil {
				return err
			}
			defer tpm.FlushContext(conn, s)
			if err := tpm.PolicyPCR(conn, s, pcr[:], selection); err != nil {
				return err
			}
			if err := tpm.PolicyPassword(conn, s); err != nil {
				return err
			}
			_, err = tpm.SignWithSession(conn, s, witnessHandle, string(secret[:]), input[:], nil, scheme)
			return err
		}
		if err := sign(c.Witness); err != nil {
			t.Fatalf("authorized signing failed: %v", err)
		}
		if err := sign([32]byte{5}); err == nil {
			t.Fatal("wrong password signed")
		}
		if err := tpm.PCRExtend(conn, 11, tpm.AlgSHA256, measurement[:], ""); err != nil {
			t.Fatal(err)
		}
		if err := sign(c.Witness); err == nil {
			t.Fatal("changed PCR signed")
		}
	})
	t.Run("retry from maintenance PCRs leaves written ledger untouched", func(t *testing.T) {
		auth, err := tpmutil.Pack(tpm.HandlePasswordSession, tpmutil.U16Bytes(nil), byte(tpm.AttrContinueSession), tpmutil.U16Bytes(c.Ledger[:]))
		if err != nil {
			t.Fatal(err)
		}
		_, rc, err := tpmutil.RunCommand(conn, tpm.TagSessions, tpmutil.Command(m.TPMCCNVExtend), ledgerIndex, ledgerIndex, uint32(len(auth)), tpmutil.RawBytes(auth), tpmutil.U16Bytes(measurement[:]))
		if err != nil || rc != tpmutil.RCSuccess {
			t.Fatalf("write fixture ledger: %v %#x", err, rc)
		}
		ledger := func() []byte {
			t.Helper()
			head, err := tpm.NVReadEx(conn, ledgerIndex, ledgerIndex, string(c.Ledger[:]), 32)
			if err != nil {
				t.Fatal(err)
			}
			return head
		}
		before := ledger()
		next := [32]byte{100}
		retry, err := Check(conn, pcr, next, c)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Verify(retry, next, [32]byte(policy))
		if err != nil || got != id || !bytes.Equal(before, ledger()) {
			t.Fatalf("retry altered the identity or ledger: %v", err)
		}
		bad := c
		bad.Ledger[0]++
		if _, err := Enroll(conn, pcr, next, bad); err == nil || !strings.Contains(err.Error(), "ledger authorization") {
			t.Fatalf("wrong written ledger authorization: %v", err)
		}
	})
}

type interruptedTPM struct {
	net.Conn
	command m.TPMCC
	count   int
}

func (d *interruptedTPM) Write(b []byte) (int, error) {
	if len(b) >= 10 && m.TPMCC(binary.BigEndian.Uint32(b[6:10])) == d.command {
		d.count--
		if d.count == 0 {
			return 0, errors.New("simulated connection interruption before TPM mutation")
		}
	}
	return d.Conn.Write(b)
}

func TestEnrollmentResume(t *testing.T) {
	for _, cut := range []struct {
		name     string
		command  m.TPMCC
		count    int
		signable bool
	}{
		{"between persistent keys", m.TPMCCEvictControl, 2, false},
		{"before defining ledger", m.TPMCCNVDefineSpace, 1, true},
	} {
		t.Run(cut.name, func(t *testing.T) {
			conn := tpmfixture.Open(t)
			pcr, nonce := [32]byte{10}, [32]byte{20}
			c := Credentials{Witness: [32]byte{30}, AK: [32]byte{40}, Ledger: [32]byte{50}}
			d := &interruptedTPM{Conn: conn, command: cut.command, count: cut.count}
			if out, err := Enroll(d, pcr, nonce, c); err == nil || out.Version != 0 || d.count != 0 {
				t.Fatalf("interruption should return no receipt: %v", err)
			}
			_, akName, _, err := tpm.ReadPublic(conn, akHandle)
			if err != nil {
				t.Fatal(err)
			}
			_, witnessName, _, err := tpm.ReadPublic(conn, witnessHandle)
			if cut.signable && err != nil || !cut.signable && !missing(err) {
				t.Fatalf("unexpected witness persistence at interruption: %v", err)
			}
			if _, err := tpm.NVReadPublic(conn, ledgerIndex); !missing(err) {
				t.Fatalf("unexpected ledger at interruption: %v", err)
			}
			if out, err := Check(conn, pcr, nonce, c); err == nil || out.Version != 0 {
				t.Fatalf("continuity check accepted missing state: %v", err)
			}
			if _, err := tpm.NVReadPublic(conn, ledgerIndex); !missing(err) {
				t.Fatalf("continuity check created a missing ledger: %v", err)
			}
			if _, err := Enroll(conn, pcr, nonce, c); err != nil {
				t.Fatal(err)
			}
			for _, check := range []struct {
				handle tpmutil.Handle
				name   []byte
			}{{akHandle, akName}, {witnessHandle, witnessName}} {
				_, resumed, _, err := tpm.ReadPublic(conn, check.handle)
				if err != nil || len(check.name) != 0 && !bytes.Equal(check.name, resumed) {
					t.Fatalf("retry changed persistent key %#x: %v", check.handle, err)
				}
			}
			if pub, err := tpm.NVReadPublic(conn, ledgerIndex); err != nil || pub.Attributes != ledgerFlags {
				t.Fatalf("unexpected ledger state after retry: %v", err)
			}
		})
	}
}
