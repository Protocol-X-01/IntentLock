// Copyright 2026 Protocol-X. See LICENSE.
package provision

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"intentlock/azure-evidence/openhcl"
	"intentlock/azure-evidence/verification"
)

func TestInventoryApprovalSeparation(t *testing.T) {
	now := time.Now()
	f := newFixture(t, []byte("{}"))
	p := f.server.Approval.Plan
	p.BundleSHA256 = InventoryBundleDigest()
	p.LedgerHead = ""
	if _, err := Sign(p, f.reviewer, now); err == nil {
		t.Fatal("inventory approval accepted a witness pin")
	}
	p.Witness = ""
	a, err := Sign(p, f.reviewer, now)
	if err != nil {
		t.Fatal(err)
	}
	message, err := p.message(now)
	if err != nil || !strings.HasPrefix(string(message), inventoryDomain) {
		t.Fatal("inventory signature domain was not isolated")
	}
	if _, err := authorize(a, f.server.Reviewer, now); err != nil {
		t.Fatal(err)
	}
	a.Plan.BundleSHA256 = AuditBundleDigest()
	if _, err := authorize(a, f.server.Reviewer, now); err == nil {
		t.Fatal("inventory signature accepted as an audit")
	}
	a.Plan.BundleSHA256 = InventoryBundleDigest()
	f.server.Approval = a
	server, guest := f.exchange(t)
	if server == nil || guest == nil || f.reads.Load() != 0 || f.stages.Load() != 0 {
		t.Fatal("credential release accepted an inventory plan")
	}
}

func TestInventoryCapturesForSeparateAuthentication(t *testing.T) {
	dir := os.Getenv("IL_AZURE_EVIDENCE_FIXTURE")
	if dir == "" {
		t.Skip("set IL_AZURE_EVIDENCE_FIXTURE to a private Azure capture")
	}
	read := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	var enrolled verification.Policy
	if err := json.Unmarshal(read("offline-lab-policy.json"), &enrolled); err != nil {
		t.Fatal(err)
	}
	p := verification.InventoryPolicy{
		Product: enrolled.Product, Measurement: enrolled.Measurement, VMUniqueID: enrolled.VMUniqueID,
		GuestPolicy: enrolled.GuestPolicy, MinTCB: enrolled.MinTCB, MinSVN: enrolled.MinSVN,
		PermitProvisionalFirmware: enrolled.PermitProvisionalFirmware,
		PCR7:                      enrolled.PCR7, PCR10: enrolled.PCR10, PCR11: strings.Repeat("ab", 32),
	}
	profile, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, profile)
	plan := f.server.Approval.Plan
	plan.BundleSHA256, plan.Witness, plan.LedgerHead = InventoryBundleDigest(), "", ""
	a, err := Sign(plan, f.reviewer, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f.server.Approval = a
	replay := openhcl.Evidence{
		Boot: read("boot.hcl"), Fresh: read("b.fresh.hcl"), Quote: read("quote.msg"), Signature: read("quote.sig"),
	}
	vcek, crl := read("amd-kds/vcek.pem"), read("amd-kds/Genoa.crl")
	var c InventoryCapture
	server, guest := roundTrip(t, func(ctx context.Context, conn net.Conn) error {
		c, err = CaptureInventory(ctx, conn, f.server.AttestOptions)
		return err
	}, func(ctx context.Context, conn net.Conn) error {
		return receive(ctx, conn, f.guest, func(context.Context, openhcl.Challenges) (openhcl.Evidence, error) {
			return replay, nil
		})
	})
	if server != nil || !errors.Is(guest, ErrInventoryOnly) ||
		f.reads.Load() != 0 || f.stages.Load() != 0 || c.UnverifiedHint.Product != enrolled.Product {
		t.Fatalf("unexpected inventory exchange: server=%v guest=%v", server, guest)
	}
	expected := "fresh SNP report does not bind the verifier challenge"
	now := time.Now()
	policy, err := AuthenticateInventory(c, a, f.server.Reviewer, profile, vcek, crl, now)
	if err == nil || !strings.Contains(err.Error(), expected) && !strings.Contains(err.Error(), "CRL is invalid or stale") ||
		policy != (verification.Policy{}) {
		t.Fatalf("inventory accepted evidence from an old TLS session: %v", err)
	}
	for _, change := range []func(*InventoryCapture){
		func(x *InventoryCapture) { x.ApprovalSHA256 = strings.Repeat("aa", 32) },
		func(x *InventoryCapture) { x.CollectedAt = now.Add(-31 * time.Minute).Unix() },
		func(x *InventoryCapture) { x.CollectedAt = now.Add(time.Minute).Unix() },
	} {
		candidate := c
		change(&candidate)
		if _, err := AuthenticateInventory(candidate, a, f.server.Reviewer, profile, vcek, crl, now); err == nil || !strings.Contains(err.Error(), "stale or not bound") {
			t.Fatalf("wrong capture custody check: %v", err)
		}
	}
	nonce := func(path string) []byte {
		t.Helper()
		out, err := hex.DecodeString(strings.TrimSpace(string(read(path))))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	recorded := time.Date(2026, time.December, 21, 12, 35, 0, 0, time.UTC)
	ch := openhcl.Challenges{SNP: [64]byte(nonce("report-b.nonce")), TPM: [32]byte(nonce("quote.nonce"))}
	if _, err := verification.VerifyInventory(p, replay, ch, vcek, crl, recorded); err == nil || !strings.Contains(err.Error(), "TPM quote") {
		t.Fatalf("Ubuntu probe enrolled despite wrong appliance PCR11: %v", err)
	}
	p.VMUniqueID += "-different"
	if _, err := verification.VerifyInventory(p, replay, ch, vcek, crl, recorded); err == nil || !strings.Contains(err.Error(), "VM identity") {
		t.Fatalf("inventory accepted wrong VM identity: %v", err)
	}
	if _, err := AuthenticateInventory(c, a, ed25519.PublicKey(make([]byte, 32)), profile, vcek, crl, now); err == nil {
		t.Fatal("unauthorized independent reviewer accepted")
	}
}
