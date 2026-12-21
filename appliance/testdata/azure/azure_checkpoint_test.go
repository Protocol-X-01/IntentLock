// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	tpm "github.com/google/go-tpm/legacy/tpm2"
	"intentlock/azure-evidence/enrollment"
	"intentlock/azure-evidence/testsupport/tpmfixture"
)

func TestAzureLedgerContinuityWithTPMRestart(t *testing.T) {
	stateDir := t.TempDir()
	active := t.TempDir()
	old := t.TempDir()
	root := hash([]byte("independently approved council"))
	c := enrollment.Credentials{Witness: [32]byte{1}, Ledger: [32]byte{2}, AK: [32]byte{3}}
	storage := [32]byte{4}
	conn, stop := tpmfixture.Start(t, stateDir)
	pcr, nonce := [32]byte{45}, [32]byte{46}
	if _, err := enrollment.Enroll(conn, pcr, nonce, c); err != nil {
		t.Fatal(err)
	}
	ledger := func(path string, rw io.ReadWriteCloser) *device {
		t.Helper()
		dir, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { dir.Close() })
		return &device{
			dir: dir, rw: rw, auth: append(append([]byte{}, c.Witness[:]...), c.Ledger[:]...),
			storage: storage[:],
		}
	}
	d := ledger(active, conn)
	if err := os.Mkdir(filepath.Join(active, "lost+found"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := checkAzureLedger(d, root, "empty"); err != nil {
		t.Fatalf("fresh ext4-style directory refused: %v", err)
	}
	s := witnessLedger{Root: root, Roster: root, Data: image{policyKey: root}}
	if err := d.save(s, ""); err != nil {
		t.Fatal(err)
	}
	first, err := d.head()
	if err != nil || !nonzero(first) {
		t.Fatalf("initial TPM head: %v", err)
	}
	older, err := os.ReadFile(filepath.Join(active, first))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, first), older, 0600); err != nil {
		t.Fatal(err)
	}
	s.Data["/il18/consent/"+root] = "stopped"
	if err := d.save(s, first); err != nil {
		t.Fatal(err)
	}
	latest, err := d.head()
	if err != nil || !nonzero(latest) || latest == first {
		t.Fatalf("updated TPM head: %v", err)
	}
	stop()
	conn, _ = tpmfixture.Start(t, stateDir)
	d = ledger(active, conn)
	if err := checkAzureLedger(d, root, latest); err != nil {
		t.Fatalf("current ledger rejected after software TPM restart: %v", err)
	}
	if err := checkAzureLedger(d, root, first); err == nil {
		t.Fatal("prior independently pinned head accepted")
	}
	if err := checkAzureLedger(d, hash([]byte("other council")), latest); err == nil {
		t.Fatal("checkpoint from another council accepted")
	}
	if err := checkAzureLedger(ledger(old, conn), root, latest); err == nil {
		t.Fatal("older ledger disk accepted under the retained TPM head")
	}
	conn, _ = tpmfixture.Start(t, t.TempDir())
	if _, err := enrollment.Enroll(conn, pcr, nonce, c); err != nil {
		t.Fatal(err)
	}
	if err := checkAzureLedger(ledger(old, conn), root, latest); err == nil {
		t.Fatal("fresh TPM accepted against an established ledger head")
	}
	if err := checkAzureLedger(ledger(t.TempDir(), conn), root, latest); err == nil {
		t.Fatal("an empty replacement ledger and TPM accepted against an established ledger head")
	}
	if err := checkAzureLedger(ledger(old, conn), root, "empty"); err == nil {
		t.Fatal("fresh TPM plus old disk was treated as an empty ledger")
	}
}

func TestAzureCheckpointRejectsSubstitutionAndReplay(t *testing.T) {
	witness, witnessKey := testKey(t)
	ak, akKey := testKey(t)
	root, nonce := hash(nil), hash([]byte("trusted checkpoint nonce"))
	p := Platform{Witness: witness, AK: ak, Qualified: "000b" + root, Firmware: 9,
		PCR0: root, PCR2: root, PCR4: root, PCR11: root, IMAPrefix: root, Executable: root}
	cp := ledgerCheckpoint{Root: root, Witness: witness, Head: hash([]byte("ledger revision")), Nonce: nonce}
	sign := func(key *ecdsa.PrivateKey, data []byte) []byte {
		t.Helper()
		h := sha256.Sum256(data)
		result, err := ecdsa.SignASN1(rand.Reader, key, h[:])
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	msg := message("azure-ledger-checkpoint", cp)
	signature := sign(witnessKey, msg)
	a := tpm.AttestationData{Magic: 0xff544347, Type: tpm.TagAttestQuote,
		QualifiedSigner: tpm.Name{Digest: &tpm.HashValue{Alg: tpm.AlgSHA256, Value: unhex(root)}},
		ExtraData:       quoteInput(witness, msg, signature), FirmwareVersion: 9,
		ClockInfo: tpm.ClockInfo{Safe: 1}, AttestedQuoteInfo: &tpm.QuoteInfo{PCRSelection: selected, PCRDigest: p.digest()}}
	wire, err := a.Encode()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := json.Marshal(evidence{signature, wire, sign(akKey, wire)})
	if err != nil {
		t.Fatal(err)
	}
	c := Council{Platforms: []Platform{p}}
	encode := func(value ledgerCheckpoint) []byte {
		t.Helper()
		raw, err := json.Marshal(signedCheckpoint{Checkpoint: value, Proof: proof})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if _, err := verifyAzureCheckpoint(c, root, witness, nonce, encode(cp)); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyAzureCheckpoint(c, root, witness, hash([]byte("fresh")), encode(cp)); err == nil {
		t.Fatal("played an old checkpoint on a fresh request")
	}
	cp.Head = hash([]byte("substituted head"))
	if _, err := verifyAzureCheckpoint(c, root, witness, nonce, encode(cp)); err == nil {
		t.Fatal("substituted checkpoint head accepted")
	}
}
