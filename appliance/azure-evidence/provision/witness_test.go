// Copyright 2026 Protocol-X. See LICENSE.
package provision

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/google/go-sev-guest/abi"
	sevlab "github.com/google/go-sev-guest/testing"
	tpm "github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpmutil"

	"intentlock/azure-evidence/enrollment"
	"intentlock/azure-evidence/openhcl"
	"intentlock/azure-evidence/testsupport/tpmfixture"
)

func syntheticHCL(t *testing.T, key *rsa.PublicKey) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kid": "HCLAkPub", "kty": "RSA", "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(body)
	var data [64]byte
	copy(data[:], h[:])
	snp := sevlab.TestRawReportV3(data, abi.FmsToCpuid1Eax(0x19, 1, 1))
	hcl := make([]byte, 32+abi.ReportSize+20)
	copy(hcl, "HCLA")
	copy(hcl[32:], snp[:])
	binary.LittleEndian.PutUint32(hcl[32+abi.ReportSize+8:], 2)
	binary.LittleEndian.PutUint32(hcl[32+abi.ReportSize+12:], 1)
	binary.LittleEndian.PutUint32(hcl[32+abi.ReportSize+16:], uint32(len(body)))
	return append(hcl, body...)
}

func TestWitnessEnrollmentAcrossTLS(t *testing.T) {
	conn := tpmfixture.Open(t)
	platform := tpm.Public{Type: tpm.AlgRSA, NameAlg: tpm.AlgSHA256, Attributes: tpm.FlagSignerDefault | tpm.FlagNoDA,
		RSAParameters: &tpm.RSAParams{Sign: &tpm.SigScheme{Alg: tpm.AlgRSASSA, Hash: tpm.AlgSHA256}, KeyBits: 2048}}
	h, key, err := tpm.CreatePrimary(conn, tpm.HandleOwner, tpm.PCRSelection{}, "", "", platform)
	if err != nil {
		t.Fatal(err)
	}
	if err := tpm.EvictControl(conn, "", tpm.HandleOwner, h, 0x81000003); err != nil {
		t.Fatal(err)
	}
	if err := tpm.FlushContext(conn, h); err != nil {
		t.Fatal(err)
	}
	boot := syntheticHCL(t, key.(*rsa.PublicKey))
	var values []byte
	for _, index := range []int{0, 2, 4, 7, 10, 11} {
		value := sha256.Sum256([]byte{byte(index)})
		if err := tpm.PCRExtend(conn, tpmutil.Handle(index), tpm.AlgSHA256, value[:], ""); err != nil {
			t.Fatal(err)
		}
		next := sha256.Sum256(append(make([]byte, 32), value[:]...))
		values = append(values, next[:]...)
	}
	pcr := sha256.Sum256(values)
	raw, err := json.Marshal(WitnessAuthorization{
		PCRComposite: fmt.Sprintf("%x", pcr),
		Auth:         append(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)...),
		AKAuth:       bytes.Repeat([]byte{3}, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, []byte("{}"))
	plan := f.server.Approval.Plan
	plan.Witness, plan.EnrollWitness, plan.LedgerHead = "", true, ""
	plan.BundleSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
	plan.WitnessPCRComposite = fmt.Sprintf("%x", pcr)
	f.server.Approval, err = Sign(plan, f.reviewer, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f.guest.TPM = transport.FromReadWriter(conn)
	preflight := sha256.Sum256([]byte("test witness preflight nonce"))
	quote, signature, err := openhcl.QuoteWitnessPCRs(f.guest.TPM, preflight)
	if err != nil {
		t.Fatal(err)
	}
	if err := enrollment.VerifyAzureEnrollmentPCRs(quote, signature, pcr, preflight, key.(*rsa.PublicKey)); err != nil {
		t.Fatal(err)
	}
	other := sha256.Sum256([]byte("another witness preflight nonce"))
	if err := enrollment.VerifyAzureEnrollmentPCRs(quote, signature, pcr, other, key.(*rsa.PublicKey)); err == nil {
		t.Fatal("witness PCR preflight quote accepted for a different session challenge")
	}
	signature[len(signature)-1] ^= 1
	if err := enrollment.VerifyAzureEnrollmentPCRs(quote, signature, pcr, preflight, key.(*rsa.PublicKey)); err == nil {
		t.Fatal("witness PCR preflight quote accepted with a changed signature")
	}
	var reads, enrolled int
	o := WitnessOptions{
		AttestOptions: f.server.AttestOptions, Receipts: f.server.Receipts,
		ReadAuthorization: func(context.Context) ([]byte, error) {
			reads++
			return bytes.Clone(raw), nil
		},
	}
	f.guest.Enroll = func(_ context.Context, w WitnessAuthorization, nonce [32]byte) (enrollment.AzureReceipt, error) {
		enrolled++
		pcr, c, err := w.Decode()
		if err != nil {
			return enrollment.AzureReceipt{}, err
		}
		return enrollment.EnrollAzure(conn, pcr, nonce, c)
	}
	var identity enrollment.AzureIdentity
	exchange := func(stale bool) (error, error) {
		t.Helper()
		return roundTrip(t, func(ctx context.Context, conn net.Conn) error {
			got, err := enrollWitness(ctx, conn, o, verifyTestBinding)
			identity = got
			return err
		}, func(ctx context.Context, conn net.Conn) error {
			return receive(ctx, conn, f.guest, func(ctx context.Context, ch openhcl.Challenges) (openhcl.Evidence, error) {
				e, err := f.collect(ctx, ch)
				e.Boot = boot
				if stale {
					e.Quote = make([]byte, 32)
				}
				return e, err
			})
		})
	}
	server, guest := exchange(true)
	if server == nil || guest == nil || reads != 0 || enrolled != 0 {
		t.Fatal("mismatched attestation reached TPM authorizations")
	}
	approved := o.Approval
	wrong := approved.Plan
	wrong.WitnessPCRComposite = fmt.Sprintf("%x", sha256.Sum256([]byte("different witness PCR composite")))
	o.Approval, err = Sign(wrong, f.reviewer, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	server, guest = exchange(false)
	if server == nil || server.Error() != "OpenHCL witness enrollment PCR quote refused" || guest == nil || reads != 0 || enrolled != 0 {
		t.Fatalf("wrong witnessed PCR composite reached authorization: %v %v", server, guest)
	}
	o.Approval = approved
	server, guest = f.exchange(t)
	if server == nil || guest == nil || f.reads.Load() != 0 || f.stages.Load() != 0 {
		t.Fatal("normal release accepted a witness enrollment approval")
	}
	server, guest = exchange(false)
	if server != nil || !errors.Is(guest, ErrWitnessEnrolled) || identity.Witness == "" || enrolled != 1 || reads != 1 || f.stages.Load() != 0 {
		t.Fatalf("witness enrollment failed: %v / %v", server, guest)
	}
	server, guest = exchange(false)
	if server == nil || guest == nil || enrolled != 1 || identity != (enrollment.AzureIdentity{}) {
		t.Fatal("enrollment replay caused another TPM mutation")
	}
}
