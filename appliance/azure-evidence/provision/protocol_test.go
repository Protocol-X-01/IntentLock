// Copyright 2026 Protocol-X. See LICENSE.
package provision

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"intentlock/azure-evidence/openhcl"
	"intentlock/azure-evidence/verification"
)

const testName = "provisioner.intentlock.test"

func testWitness(s byte) string {
	curve := elliptic.P256()
	x, y := curve.ScalarBaseMult([]byte{s})
	return fmt.Sprintf("%x", elliptic.MarshalCompressed(curve, x, y))
}

func testCertificate(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{testName},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:        true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, leaf
}

type testProvision struct {
	server                     ReleaseOptions
	guest                      GuestOptions
	reviewer                   ed25519.PrivateKey
	reads, collections, stages atomic.Int32
}

func newFixture(t *testing.T, enrollment []byte) *testProvision {
	t.Helper()
	public, reviewer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	capsule := []byte("synthetic witness bundle")
	plan, err := Sign(Plan{
		ManifestSHA256:   fmt.Sprintf("%x", sha256.Sum256([]byte("approved image"))),
		EnrollmentSHA256: fmt.Sprintf("%x", sha256.Sum256(enrollment)),
		BundleSHA256:     fmt.Sprintf("%x", sha256.Sum256(capsule)),
		Witness:          testWitness(1),
		LedgerHead:       "empty",
		Expires:          time.Now().Add(time.Hour).Unix(),
	}, reviewer, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, leaf := testCertificate(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := OpenReceiptStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	f := &testProvision{reviewer: reviewer}
	f.server = ReleaseOptions{
		AttestOptions: AttestOptions{Certificate: cert, Reviewer: public, Approval: plan, Enrollment: enrollment},
		Receipts:      store, ReadBundle: func(context.Context) ([]byte, error) {
			f.reads.Add(1)
			return bytes.Clone(capsule), nil
		},
	}
	f.guest = GuestOptions{Provisioner: leaf, ServerName: testName, Reviewer: public, Stage: func(_ context.Context, received Plan, raw []byte) error {
		if received.Witness != plan.Plan.Witness || !bytes.Equal(raw, capsule) {
			return fmt.Errorf("wrong test bundle")
		}
		f.stages.Add(1)
		return nil
	}}
	return f
}

func (f *testProvision) collect(_ context.Context, c openhcl.Challenges) (openhcl.Evidence, error) {
	f.collections.Add(1)
	return openhcl.Evidence{Fresh: c.SNP[:], Quote: c.TPM[:]}, nil
}

func verifyTestBinding(e openhcl.Evidence, c openhcl.Challenges) error {
	if !bytes.Equal(e.Fresh, c.SNP[:]) || !bytes.Equal(e.Quote, c.TPM[:]) {
		return fmt.Errorf("test evidence bound to a different session")
	}
	return nil
}

func TestReleaseRefusesEnrollmentOutsideSignedContinuity(t *testing.T) {
	current := verification.Policy{
		VMUniqueID: "same-azure-vm",
		ReportID:   strings.Repeat("11", 32),
		AKSHA256:   strings.Repeat("22", 32),
	}
	pins, err := current.Pins()
	if err != nil {
		t.Fatal(err)
	}
	current.ReportID = strings.Repeat("33", 32)
	current.AKSHA256 = strings.Repeat("44", 32)
	raw, err := json.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	fixture := newFixture(t, raw)
	now := time.Now()
	plan := fixture.server.Approval.Plan
	plan.Continuity = &pins
	fixture.server.Approval, err = Sign(plan, fixture.reviewer, now)
	if err != nil {
		t.Fatal(err)
	}
	server, peer := net.Pipe()
	defer peer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := Release(ctx, server, fixture.server); err == nil ||
		!strings.Contains(err.Error(), "does not match the signed continuity pins") {
		t.Fatalf("wrong rejection for a replaced TPM attestation key: %v", err)
	}
	if fixture.reads.Load() != 0 {
		t.Fatal("an incompatible enrollment opened the private bundle")
	}
}

func roundTrip(t *testing.T, server, guest func(context.Context, net.Conn) error) (error, error) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ready := make(chan error, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			ready <- err
			return
		}
		defer c.Close()
		ready <- server(ctx, c)
	}()
	dialer := net.Dialer{}
	c, err := dialer.DialContext(ctx, "tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	err = guest(ctx, c)
	c.Close()
	return <-ready, err
}

func (f *testProvision) exchange(t *testing.T) (error, error) {
	return roundTrip(t, func(ctx context.Context, c net.Conn) error {
		return release(ctx, c, f.server, verifyTestBinding)
	}, func(ctx context.Context, c net.Conn) error {
		return receive(ctx, c, f.guest, f.collect)
	})
}

func TestReleaseExchange(t *testing.T) {
	t.Run("verified session stages once across receipt-store reopen", func(t *testing.T) {
		f := newFixture(t, []byte("{}"))
		server, guest := f.exchange(t)
		if server != nil || guest != nil || f.stages.Load() != 1 || f.reads.Load() != 1 {
			t.Fatalf("positive exchange failed: server=%v guest=%v", server, guest)
		}
		receiptDir := f.server.Receipts.directory.Name()
		reopened, err := OpenReceiptStore(receiptDir)
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()
		f.server.Receipts = reopened
		server, guest = f.exchange(t)
		if server == nil || guest == nil || f.stages.Load() != 1 || !strings.Contains(server.Error(), "consume release approval") {
			t.Fatalf("replayed approval not rejected: server=%v guest=%v", server, guest)
		}
	})
	t.Run("failed staging leaves approval consumed", func(t *testing.T) {
		f := newFixture(t, []byte("{}"))
		stage := f.guest.Stage
		f.guest.Stage = func(context.Context, Plan, []byte) error { return fmt.Errorf("test write failure") }
		server, guest := f.exchange(t)
		if server == nil || guest == nil {
			t.Fatalf("staging failure reported success: %v %v", server, guest)
		}
		if errors.Is(server, ErrLedgerRefused) {
			t.Fatal("an installer error was reported as an authenticated ledger refusal")
		}
		f.guest.Stage = stage
		server, guest = f.exchange(t)
		if server == nil || guest == nil || f.stages.Load() != 0 || !strings.Contains(server.Error(), "consume release approval") {
			t.Fatalf("failed staging enabled unexpected retry: server=%v guest=%v", server, guest)
		}
	})
	t.Run("attested ledger refusal has a distinct outcome and consumes approval", func(t *testing.T) {
		f := newFixture(t, []byte("{}"))
		var attempts int
		f.guest.Stage = func(context.Context, Plan, []byte) error {
			attempts++
			return ErrLedgerRefused
		}
		server, guest := f.exchange(t)
		if !errors.Is(server, ErrLedgerRefused) || !errors.Is(guest, ErrLedgerRefused) || attempts != 1 {
			t.Fatalf("missing authenticated refusal: server=%v guest=%v attempts=%d", server, guest, attempts)
		}
		server, guest = f.exchange(t)
		if server == nil || guest == nil || attempts != 1 || !strings.Contains(server.Error(), "consume release approval") {
			t.Fatalf("ledger refusal enabled replay: server=%v guest=%v attempts=%d", server, guest, attempts)
		}
	})
	t.Run("wrong TLS pin fails before guest collection", func(t *testing.T) {
		f := newFixture(t, []byte("{}"))
		_, f.guest.Provisioner = testCertificate(t)
		server, guest := f.exchange(t)
		if server == nil || guest == nil || f.collections.Load() != 0 || f.reads.Load() != 0 {
			t.Fatalf("incorrect TLS pin reached protected phase: %v %v", server, guest)
		}
	})
	t.Run("wrong reviewer fails before guest collection", func(t *testing.T) {
		f := newFixture(t, []byte("{}"))
		key, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		f.guest.Reviewer = key
		server, guest := f.exchange(t)
		if server == nil || guest == nil || f.collections.Load() != 0 || f.reads.Load() != 0 {
			t.Fatalf("incorrect reviewer reached protected phase: %v %v", server, guest)
		}
	})
	t.Run("wrong enrollment fails before release", func(t *testing.T) {
		f := newFixture(t, []byte("{}"))
		f.server.Enrollment = []byte("{ }")
		server, guest := f.exchange(t)
		if server == nil || guest == nil || f.reads.Load() != 0 || f.stages.Load() != 0 {
			t.Fatalf("incorrect enrollment reached release: %v %v", server, guest)
		}
	})
	t.Run("mismatched bundle never stages", func(t *testing.T) {
		f := newFixture(t, []byte("{}"))
		f.server.ReadBundle = func(context.Context) ([]byte, error) { return []byte("different test secret"), nil }
		server, guest := f.exchange(t)
		if server == nil || guest == nil || f.stages.Load() != 0 {
			t.Fatalf("mismatched bundle reached stage: %v %v", server, guest)
		}
	})
	t.Run("old session challenge never opens bundle", func(t *testing.T) {
		f := newFixture(t, []byte("{}"))
		var stale openhcl.Evidence
		first, guest := roundTrip(t, func(ctx context.Context, c net.Conn) error {
			return release(ctx, c, f.server, verifyTestBinding)
		}, func(ctx context.Context, c net.Conn) error {
			return receive(ctx, c, f.guest, func(ctx context.Context, ch openhcl.Challenges) (openhcl.Evidence, error) {
				stale, _ = f.collect(ctx, ch)
				return stale, nil
			})
		})
		if first != nil || guest != nil {
			t.Fatalf("initial exchange failed: %v %v", first, guest)
		}
		f.reads.Store(0)
		server, guest := roundTrip(t, func(ctx context.Context, c net.Conn) error {
			return release(ctx, c, f.server, verifyTestBinding)
		}, func(ctx context.Context, c net.Conn) error {
			return receive(ctx, c, f.guest, func(context.Context, openhcl.Challenges) (openhcl.Evidence, error) { return stale, nil })
		})
		if server == nil || guest == nil || f.reads.Load() != 0 {
			t.Fatalf("stale handshake evidence reached the bundle source: %v %v", server, guest)
		}
	})
}

func TestProductionRejectsRetainedAzureEvidenceOnFreshSession(t *testing.T) {
	dir := os.Getenv("IL_AZURE_EVIDENCE_FIXTURE")
	if dir == "" {
		t.Skip("set IL_AZURE_EVIDENCE_FIXTURE to the private Azure capture")
	}
	read := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	f := newFixture(t, read("offline-lab-policy.json"))
	f.server.VCEK = read("amd-kds/vcek.pem")
	f.server.CRL = read("amd-kds/Genoa.crl")
	captured := openhcl.Evidence{Boot: read("boot.hcl"), Fresh: read("b.fresh.hcl"), Quote: read("quote.msg"), Signature: read("quote.sig")}
	want := "does not bind the verifier challenge"
	crl, err := x509.ParseRevocationList(f.server.CRL)
	if err != nil {
		t.Fatal(err)
	}
	if now := time.Now(); now.Before(crl.ThisUpdate) || !now.Before(crl.NextUpdate) {
		// Archive fixtures eventually expire. The public release path uses
		// current time, and the offline verifier tests use the capture time.
		want = "AMD CRL is invalid or stale"
	}
	server, guest := roundTrip(t, func(ctx context.Context, c net.Conn) error { return Release(ctx, c, f.server) },
		func(ctx context.Context, c net.Conn) error {
			return receive(ctx, c, f.guest, func(context.Context, openhcl.Challenges) (openhcl.Evidence, error) { return captured, nil })
		})
	if server == nil || guest == nil || f.reads.Load() != 0 || f.stages.Load() != 0 || !strings.Contains(server.Error(), want) {
		t.Fatalf("real verifier did not refuse stale hardware evidence at the challenge gate: %v %v", server, guest)
	}
	var p verification.Policy
	if err := json.Unmarshal(f.server.Enrollment, &p); err != nil {
		t.Fatal(err)
	}
	// The Ubuntu capability probe did not have the appliance's nonzero UKI
	// PCR 11. A rejected replay never reaches this alternate quote reference.
	p.PCR11 = strings.Repeat("bb", 32)
	updated, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	f.server.Enrollment = updated
	plan := f.server.Approval.Plan
	plan.EnrollmentSHA256 = fmt.Sprintf("%x", sha256.Sum256(updated))
	plan.BundleSHA256 = AuditBundleDigest()
	plan.LedgerHead = ""
	plan.Witness = ""
	plan.AuditBaselinePCR11 = strings.Repeat("aa", 32)
	f.server.Approval, err = Sign(plan, f.reviewer, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	server, guest = roundTrip(t, func(ctx context.Context, c net.Conn) error {
		result, err := AuditBoot(ctx, c, f.server.AttestOptions)
		if result != (BootAudit{}) {
			return errors.New("audit emitted a finding from replayed evidence")
		}
		return err
	}, func(ctx context.Context, c net.Conn) error {
		return receive(ctx, c, f.guest, func(context.Context, openhcl.Challenges) (openhcl.Evidence, error) { return captured, nil })
	})
	if server == nil || !strings.Contains(server.Error(), want) || !errors.Is(guest, ErrAuditOnly) || f.stages.Load() != 0 {
		t.Fatalf("boot audit gave the wrong replay result: %v %v", server, guest)
	}
}

func TestBootAuditDoesNotRelease(t *testing.T) {
	baseline := strings.Repeat("aa", 32)
	altered := verification.Policy{PCR11: strings.Repeat("bb", 32), PCR7: strings.Repeat("44", 32), PCR10: strings.Repeat("55", 32)}
	raw, err := json.Marshal(altered)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, raw)
	releaseApproval := f.server.Approval
	plan := releaseApproval.Plan
	plan.BundleSHA256 = AuditBundleDigest()
	plan.LedgerHead = ""
	plan.Witness = ""
	plan.AuditBaselinePCR11 = baseline
	f.server.Approval, err = Sign(plan, f.reviewer, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"", strings.Repeat("00", 32), strings.ToUpper(baseline)} {
		changed := plan
		changed.AuditBaselinePCR11 = value
		if _, err := Sign(changed, f.reviewer, time.Now()); err == nil {
			t.Fatal("invalid baseline approved")
		}
	}
	amended := f.server.Approval
	amended.Plan.AuditBaselinePCR11 = strings.Repeat("cc", 32)
	if _, err := authorize(amended, f.server.Reviewer, time.Now()); err == nil {
		t.Fatal("substituted baseline PCR 11 accepted")
	}
	for _, changed := range []Plan{releaseApproval.Plan, plan} {
		changed.Witness = releaseApproval.Plan.Witness
		changed.AuditBaselinePCR11 = baseline
		if _, err := Sign(changed, f.reviewer, time.Now()); err == nil {
			t.Fatal("audit baseline and release witness were accepted together")
		}
	}
	var audit BootAudit
	server, guest := roundTrip(t, func(ctx context.Context, c net.Conn) error {
		audit, err = auditBoot(ctx, c, f.server.AttestOptions, altered, verifyTestBinding)
		return err
	}, func(ctx context.Context, c net.Conn) error { return receive(ctx, c, f.guest, f.collect) })
	if server != nil || !errors.Is(guest, ErrAuditOnly) || !audit.ReleaseWithheld ||
		audit.ExpectedPCR11 != baseline || audit.ObservedPCR11 != altered.PCR11 || f.reads.Load() != 0 || f.stages.Load() != 0 {
		t.Fatalf("audit used the release path: %v %v", server, guest)
	}
	server, guest = f.exchange(t)
	if server == nil || guest == nil || f.reads.Load() != 0 || f.stages.Load() != 0 {
		t.Fatal("audit approval accepted by credential release")
	}
	f.server.Approval = releaseApproval
	server, guest = f.exchange(t)
	if server != nil || guest != nil || f.reads.Load() != 1 || f.stages.Load() != 1 {
		t.Fatalf("audit prevented later separately approved release: %v %v", server, guest)
	}
}

func TestFrameRejectsMalformedInput(t *testing.T) {
	for _, raw := range [][]byte{{}, {0, 0, 0, 0}, {0, 0, 0, 2, 1}, {0, 0, 1, 0}} {
		if body, err := frame(bytes.NewReader(raw), 2); err == nil || body != nil {
			t.Fatal("malformed frame returned usable bytes")
		}
	}
	var w bytes.Buffer
	if err := send(&w, []byte{1}, 1); err != nil {
		t.Fatal(err)
	}
	if b, err := frame(&w, 1); err != nil || !bytes.Equal(b, []byte{1}) {
		t.Fatalf("valid frame failed: %v", err)
	}
	if err := send(io.Discard, []byte{1, 2}, 1); err == nil {
		t.Fatal("oversize frame accepted")
	}
}

func TestConcurrentApprovalConsumption(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const contenders = 12
	id := sha256.Sum256([]byte("same approval"))
	results := make(chan error, contenders)
	for i := 0; i < contenders; i++ {
		go func() {
			store, err := OpenReceiptStore(dir)
			if err != nil {
				results <- err
				return
			}
			defer store.Close()
			results <- store.consume(id)
		}()
	}
	successes := 0
	for i := 0; i < contenders; i++ {
		err := <-results
		if err == nil {
			successes++
			continue
		}
		if !strings.Contains(err.Error(), "file exists") {
			t.Fatal(err)
		}
	}
	if successes != 1 {
		t.Fatalf("approval consumed %d times", successes)
	}
}

func TestPlanSignatureAndExpiry(t *testing.T) {
	f := newFixture(t, []byte("{}"))
	now := time.Now()
	attack := f.server.Approval
	attack.Plan.BundleSHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte("wrong bundle")))
	if _, err := authorize(attack, f.server.Reviewer, now); err == nil {
		t.Fatal("amended plan accepted")
	}
	attack = f.server.Approval
	attack.Plan.Witness = testWitness(2)
	if _, err := authorize(attack, f.server.Reviewer, now); err == nil {
		t.Fatal("substituted witness key accepted")
	}
	attack = f.server.Approval
	attack.Plan.LedgerHead = fmt.Sprintf("%x", sha256.Sum256([]byte("different ledger head")))
	if _, err := authorize(attack, f.server.Reviewer, now); err == nil {
		t.Fatal("substituted ledger head accepted")
	}
	for _, head := range []string{"", strings.Repeat("0", 64), strings.Repeat("A", 64)} {
		plan := f.server.Approval.Plan
		plan.LedgerHead = head
		if _, err := Sign(plan, f.reviewer, now); err == nil {
			t.Fatal("invalid ledger head accepted in a release plan")
		}
	}
	for _, witness := range []string{"", strings.Repeat("00", 33), strings.ToUpper(testWitness(1))} {
		plan := f.server.Approval.Plan
		plan.Witness = witness
		if _, err := Sign(plan, f.reviewer, now); err == nil {
			t.Fatal("invalid witness key accepted in a release plan")
		}
	}
	if _, err := authorize(f.server.Approval, f.server.Reviewer, time.Unix(f.server.Approval.Plan.Expires, 0)); err == nil {
		t.Fatal("plan accepted after expiry")
	}
}

func TestReceiptRejectsSymlinkAndPublicDirectory(t *testing.T) {
	dir := t.TempDir()
	public := filepath.Join(dir, "public")
	if err := os.Mkdir(public, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(public, 0755); err != nil {
		t.Fatal(err)
	}
	if store, err := OpenReceiptStore(public); err == nil {
		store.Close()
		t.Fatal("accepted a non-private receipt directory")
	}
	if err := os.Chmod(public, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(public, link); err != nil {
		t.Fatal(err)
	}
	if store, err := OpenReceiptStore(link); err == nil {
		store.Close()
		t.Fatal("accepted a symlink as a receipt directory")
	}
}
