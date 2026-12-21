// Copyright 2026 Protocol-X. See LICENSE.
package verification

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"intentlock/azure-evidence/openhcl"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRetainedAzureEvidence(t *testing.T) {
	dir := os.Getenv("IL_AZURE_EVIDENCE_FIXTURE")
	if dir == "" {
		t.Skip("set IL_AZURE_EVIDENCE_FIXTURE to a private retained Azure probe")
	}
	read := func(path string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, path))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	nonce := func(path string) []byte {
		t.Helper()
		value, err := hex.DecodeString(strings.TrimSpace(string(read(path))))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	var approved Policy
	if err := json.Unmarshal(read("offline-lab-policy.json"), &approved, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	boot, a, b := read("boot.hcl"), read("a.fresh.hcl"), read("b.fresh.hcl")
	stale := read("b.fresh.hcl.stale")
	certificate, crl := read("amd-kds/vcek.pem"), read("amd-kds/Genoa.crl")
	quote, signature := read("quote.msg"), read("quote.sig")
	ca, cb, cq := nonce("report-a.nonce"), nonce("report-b.nonce"), nonce("quote.nonce")
	expiry, err := x509.ParseRevocationList(crl)
	if err != nil {
		t.Fatal(err)
	}
	// The replay uses a historical validation instant. The command uses real time.
	recordedAt := time.Date(2026, time.December, 21, 12, 35, 0, 0, time.UTC)
	verify := func(p Policy, opening, later, revocations, sig, challenge, tpmChallenge []byte, at time.Time) error {
		return Verify(p, opening, later, certificate, revocations, quote, sig, challenge, tpmChallenge, at)
	}
	for _, item := range []struct {
		name                string
		evidence, challenge []byte
	}{{"first challenge", a, ca}, {"second challenge", b, cb}} {
		t.Run(item.name, func(t *testing.T) {
			if err := verify(approved, boot, item.evidence, crl, signature, item.challenge, cq, recordedAt); err != nil {
				t.Fatal(err)
			}
		})
	}
	corrupt := func(raw []byte, offset int) []byte {
		b := bytes.Clone(raw)
		b[offset] ^= 1
		return b
	}
	badAK, badPCR, badIMA, strict, tooHigh := approved, approved, approved, approved, approved
	badAK.AKSHA256 = strings.Repeat("0", 64)
	badPCR.PCR11 = strings.Repeat("a", 64)
	badIMA.PCR10 = strings.Repeat("b", 64)
	strict.PermitProvisionalFirmware = false
	tooHigh.MinTCB |= 0xff << 56
	for _, test := range []struct {
		name, want                                                string
		p                                                         Policy
		opening, later, revocations, sig, challenge, tpmChallenge []byte
		at                                                        time.Time
	}{
		{"cross challenge", "does not bind", approved, boot, a, crl, signature, cb, cq, recordedAt},
		{"stale envelope", "does not bind", approved, boot, stale, crl, signature, cb, cq, recordedAt},
		{"wrong TPM nonce", "TPM quote", approved, boot, a, crl, signature, ca, corrupt(cq, 0), recordedAt},
		{"altered TPM signature", "TPM quote", approved, boot, a, crl, corrupt(signature, 9), ca, cq, recordedAt},
		{"unenrolled PCR", "TPM quote", badPCR, boot, a, crl, signature, ca, cq, recordedAt},
		{"unenrolled IMA PCR", "TPM quote", badIMA, boot, a, crl, signature, ca, cq, recordedAt},
		{"unenrolled AK", "does not match enrollment", badAK, boot, a, crl, signature, ca, cq, recordedAt},
		{"altered HCL claims", "claims digest", approved, boot, corrupt(a, 1250), crl, signature, ca, cq, recordedAt},
		{"altered signed SNP report", "signature", approved, corrupt(boot, 32+0x2a0), a, crl, signature, ca, cq, recordedAt},
		{"expired AMD CRL", "CRL is invalid or stale", approved, boot, a, crl, signature, ca, cq, expiry.NextUpdate},
		{"invalid AMD CRL", "CRL is invalid or stale", approved, boot, a, corrupt(crl, len(crl)-1), signature, ca, cq, recordedAt},
		{"unapproved provisional TCB", "COMMITTED_TCB", strict, boot, a, crl, signature, ca, cq, recordedAt},
		{"insufficient committed TCB", "committed TCB is below", tooHigh, boot, a, crl, signature, ca, cq, recordedAt},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := verify(test.p, test.opening, test.later, test.revocations, test.sig, test.challenge, test.tpmChallenge, test.at)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("wanted rejection containing %q, got %v", test.want, err)
			}
		})
	}
}

func FuzzParseHCL(f *testing.F) {
	f.Add([]byte{})
	f.Add(append([]byte("HCLA"), make([]byte, 1232)...))
	if dir := os.Getenv("IL_AZURE_EVIDENCE_FIXTURE"); dir != "" {
		b, err := os.ReadFile(filepath.Join(dir, "a.fresh.hcl"))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) { _, _, _ = openhcl.Parse(b) })
}
