// Copyright 2026 Protocol-X. See LICENSE.
package enrollment

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"testing"

	tpm "github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"

	"intentlock/azure-evidence/testsupport/tpmfixture"
)

func TestAzureSameInstanceEnrollment(t *testing.T) {
	conn := tpmfixture.Open(t)
	akTemplate := tpm.Public{Type: tpm.AlgRSA, NameAlg: tpm.AlgSHA256, Attributes: tpm.FlagSignerDefault | tpm.FlagNoDA,
		RSAParameters: &tpm.RSAParams{
			Sign: &tpm.SigScheme{Alg: tpm.AlgRSASSA, Hash: tpm.AlgSHA256}, KeyBits: 2048,
		}}
	h, publicKey, err := tpm.CreatePrimary(conn, tpm.HandleOwner, tpm.PCRSelection{}, "", "", akTemplate)
	if err != nil {
		t.Fatal(err)
	}
	if err := tpm.EvictControl(conn, "", tpm.HandleOwner, h, platformAK); err != nil {
		t.Fatal(err)
	}
	if err := tpm.FlushContext(conn, h); err != nil {
		t.Fatal(err)
	}
	platform := publicKey.(*rsa.PublicKey)
	var values []byte
	for _, index := range selection.PCRs {
		digest := sha256.Sum256([]byte{byte(index)})
		if err := tpm.PCRExtend(conn, tpmutil.Handle(index), tpm.AlgSHA256, digest[:], ""); err != nil {
			t.Fatal(err)
		}
		next := sha256.Sum256(append(make([]byte, 32), digest[:]...))
		values = append(values, next[:]...)
	}
	pcr := sha256.Sum256(values)
	nonce := [32]byte{12}
	c := Credentials{Witness: [32]byte{13}, AK: [32]byte{14}, Ledger: [32]byte{15}}
	if _, err := EnrollAzure(conn, [32]byte{99}, nonce, c); err == nil {
		t.Fatal("mismatched runtime PCRs permitted new persistent keys")
	}
	if _, _, _, err := tpm.ReadPublic(conn, akHandle); !missing(err) {
		t.Fatalf("runtime mismatch persisted an attestation key: %v", err)
	}
	first, err := EnrollAzure(conn, pcr, nonce, c)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyAzure(first, pcr, nonce, platform)
	if err != nil || verified.Witness == "" {
		t.Fatalf("same TPM evidence did not verify: %v", err)
	}
	if _, err := VerifyAzure(first, pcr, [32]byte{2}, platform); err == nil {
		t.Fatal("old session evidence accepted")
	}
	for _, field := range []func(*AzureReceipt) *[]byte{
		func(r *AzureReceipt) *[]byte { return &r.AKCertification },
		func(r *AzureReceipt) *[]byte { return &r.AKSignature },
		func(r *AzureReceipt) *[]byte { return &r.RuntimeQuote },
		func(r *AzureReceipt) *[]byte { return &r.RuntimeSignature },
	} {
		modified := first
		b := field(&modified)
		*b = bytes.Clone(*b)
		(*b)[len(*b)-1] ^= 1
		if _, err := VerifyAzure(modified, pcr, nonce, platform); err == nil {
			t.Fatal("modified proof accepted")
		}
	}
	other, otherKey, err := tpm.CreatePrimary(conn, tpm.HandleOwner, tpm.PCRSelection{}, "", "other", tpm.Public{
		Type: akTemplate.Type, NameAlg: akTemplate.NameAlg, Attributes: akTemplate.Attributes,
		RSAParameters: &tpm.RSAParams{Sign: akTemplate.RSAParameters.Sign, KeyBits: 2048, ModulusRaw: []byte{2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAzure(first, pcr, nonce, otherKey.(*rsa.PublicKey)); err == nil {
		t.Fatal("unrelated platform key accepted")
	}
	if err := tpm.FlushContext(conn, other); err != nil {
		t.Fatal(err)
	}
	next := [32]byte{17}
	retry, err := EnrollAzure(conn, pcr, next, c)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyAzure(retry, pcr, next, platform)
	if err != nil || got != verified {
		t.Fatalf("retry changed witness identity: %v", err)
	}
}
