// Copyright 2026 Protocol-X. See LICENSE.
package openhcl

import (
	"bytes"
	"context"
	"crypto"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-attestation/attest"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

type scriptedSource struct {
	responses               [][]byte
	reads, requests, quotes int
	requestValue            [64]byte
	quoteValue              [32]byte
	quoteErr                error
}

func (s *scriptedSource) envelope() ([]byte, error) {
	result := s.responses[min(s.reads, len(s.responses)-1)]
	s.reads++
	return result, nil
}
func (s *scriptedSource) request(n [64]byte) error {
	s.requests++
	s.requestValue = n
	return nil
}
func (s *scriptedSource) quote(n [32]byte) ([]byte, []byte, error) {
	s.quotes++
	s.quoteValue = n
	return []byte("lab quote"), []byte("lab signature"), s.quoteErr
}

func TestCollectFromCapturedResponses(t *testing.T) {
	dir := os.Getenv("IL_AZURE_EVIDENCE_FIXTURE")
	if dir == "" {
		t.Skip("set IL_AZURE_EVIDENCE_FIXTURE to a private retained Azure probe")
	}
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	hexFile := func(name string) []byte {
		t.Helper()
		raw, err := hex.DecodeString(strings.TrimSpace(string(read(name))))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	snp, nonce := [64]byte(hexFile("report-b.nonce")), [32]byte(hexFile("quote.nonce"))
	boot, a, b := read("boot.hcl"), read("a.fresh.hcl"), read("b.fresh.hcl")
	t.Run("polls asynchronously until the exact challenge", func(t *testing.T) {
		source := &scriptedSource{responses: [][]byte{boot, boot, a, b}}
		result, err := collect(context.Background(), source, snp, nonce, time.Microsecond)
		if err != nil {
			t.Fatal(err)
		}
		if source.reads != 4 || source.requests != 1 || source.quotes != 1 ||
			source.requestValue != snp || source.quoteValue != nonce ||
			!bytes.Equal(result.Boot, boot) || !bytes.Equal(result.Fresh, b) {
			t.Fatal("collector used the wrong report, quote or challenge")
		}
	})
	t.Run("discards a mixed read during refresh", func(t *testing.T) {
		mixed := bytes.Clone(b)
		mixed[1250] ^= 1
		source := &scriptedSource{responses: [][]byte{boot, mixed, b}}
		result, err := collect(context.Background(), source, snp, nonce, time.Microsecond)
		if err != nil || source.reads != 3 || source.quotes != 1 || !bytes.Equal(result.Fresh, b) {
			t.Fatalf("collector did not recover from a mixed HCL read: %v", err)
		}
	})
	t.Run("refuses stale response within deadline", func(t *testing.T) {
		source := &scriptedSource{responses: [][]byte{boot, a}}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Millisecond)
		defer cancel()
		result, err := collect(ctx, source, snp, nonce, time.Microsecond)
		if !errors.Is(err, context.DeadlineExceeded) || source.quotes != 0 || result.Boot != nil {
			t.Fatalf("wanted stale-report rejection without evidence, got %v", err)
		}
	})
	t.Run("refuses a challenge present before the write", func(t *testing.T) {
		source := &scriptedSource{responses: [][]byte{b}}
		result, err := collect(context.Background(), source, snp, nonce, time.Microsecond)
		if err == nil || source.requests != 0 || source.quotes != 0 || result.Boot != nil {
			t.Fatal("collector used evidence from an existing challenge")
		}
	})
	t.Run("returns no partial evidence if quote fails", func(t *testing.T) {
		source := &scriptedSource{responses: [][]byte{boot, b}, quoteErr: errors.New("lab quote refusal")}
		result, err := collect(context.Background(), source, snp, nonce, time.Microsecond)
		if !errors.Is(err, source.quoteErr) || result.Boot != nil || result.Fresh != nil {
			t.Fatal("collector returned evidence without a quote")
		}
	})
}

func TestAzureTPMCommands(t *testing.T) {
	program := os.Getenv("IL_AZURE_SWTPM")
	if program == "" {
		t.Skip("set IL_AZURE_SWTPM to a pinned swtpm executable")
	}
	dir := t.TempDir()
	socket := filepath.Join(dir, "tpm")
	process := exec.Command(program, "socket", "--tpm2", "--tpmstate", "dir="+dir,
		"--server", "type=unixio,path="+socket, "--flags", "not-need-init,startup-clear")
	process.Stderr = os.Stderr
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { process.Process.Kill(); process.Wait() })
	var conn net.Conn
	until := time.Now().Add(3 * time.Second)
	for conn == nil && time.Now().Before(until) {
		conn, _ = net.DialTimeout("unix", socket, 20*time.Millisecond)
		if conn == nil {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if conn == nil {
		t.Fatal("software TPM socket did not start")
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	device := &azureTPM{transport.FromReadWriter(conn)}
	for _, value := range []byte{0x5a, 0x2b} {
		var challenge [64]byte
		challenge[0] = value
		if err := device.request(challenge); err != nil {
			t.Fatal(err)
		}
		read, err := (tpm2.NVReadPublic{NVIndex: requestIndex}).Execute(device.TPM)
		if err != nil {
			t.Fatal(err)
		}
		got, err := (tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner,
			NVIndex: tpm2.NamedHandle{Handle: requestIndex, Name: read.NVName}, Size: 64}).Execute(device.TPM)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Data.Buffer, challenge[:]) {
			t.Fatal("wrong challenge in TPM NV")
		}
	}
	const size = 1300
	testEnvelope := bytes.Repeat([]byte{0x61}, size)
	define := tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
		NVIndex: reportIndex, NameAlg: tpm2.TPMAlgSHA256, DataSize: size,
		Attributes: tpm2.TPMANV{OwnerRead: true, OwnerWrite: true},
	})}
	if _, err := define.Execute(device.TPM); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < size; i += 256 {
		read, err := (tpm2.NVReadPublic{NVIndex: reportIndex}).Execute(device.TPM)
		if err != nil {
			t.Fatal(err)
		}
		_, err = (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner,
			NVIndex: tpm2.NamedHandle{Handle: reportIndex, Name: read.NVName},
			Offset:  uint16(i), Data: tpm2.TPM2BMaxNVBuffer{Buffer: testEnvelope[i:min(i+256, size)]}}).Execute(device.TPM)
		if err != nil {
			t.Fatal(err)
		}
	}
	readBack, err := device.envelope()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readBack, testEnvelope) {
		t.Fatal("HCL NV data did not survive chunked read")
	}
	// An ephemeral signing key in the disposable TPM exercises the same quote wire format.
	rsaParms := tpm2.TPMSRSAParms{KeyBits: 2048, Scheme: tpm2.TPMTRSAScheme{
		Scheme: tpm2.TPMAlgRSASSA, Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgRSASSA,
			&tpm2.TPMSSigSchemeRSASSA{HashAlg: tpm2.TPMAlgSHA256}),
	}}
	primary, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.TPMTPublic{
		Type: tpm2.TPMAlgRSA, NameAlg: tpm2.TPMAlgSHA256, Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &rsaParms),
		ObjectAttributes: tpm2.TPMAObject{SignEncrypt: true, FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, UserWithAuth: true},
	})}).Execute(device.TPM)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = (tpm2.EvictControl{Auth: tpm2.TPMRHOwner, PersistentHandle: akHandle,
		ObjectHandle: tpm2.NamedHandle{Handle: primary.ObjectHandle, Name: primary.Name}}).Execute(device.TPM); err != nil {
		t.Fatal(err)
	}
	key, err := primary.OutPublic.Contents()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := tpm2.Pub(*key)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [32]byte
	nonce[0] = 0x5a
	quote, sig, err := device.quote(nonce)
	if err != nil {
		t.Fatal(err)
	}
	pcrs := []attest.PCR{
		{Index: 7, Digest: make([]byte, 32), DigestAlg: crypto.SHA256},
		{Index: 10, Digest: make([]byte, 32), DigestAlg: crypto.SHA256},
		{Index: 11, Digest: make([]byte, 32), DigestAlg: crypto.SHA256},
	}
	verify := attest.AKPublic{Public: pub, Hash: crypto.SHA256}
	if err := verify.Verify(attest.Quote{Quote: quote, Signature: sig}, pcrs, nonce[:]); err != nil {
		t.Fatal(err)
	}
}
