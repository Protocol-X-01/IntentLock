// Copyright 2026 Protocol-X. See LICENSE.
package provision

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"net"

	"intentlock/azure-evidence/openhcl"
	"intentlock/azure-evidence/verification"
)

// ErrAuditOnly tells the measured guest to await a separate credential approval.
var ErrAuditOnly = errors.New("attestation-only audit completed without staging")

// AuditBundleDigest is the commitment to the empty payload, which Release
// categorically refuses. The existing plan signature covers this marker.
func AuditBundleDigest() string {
	return fmt.Sprintf("%x", sha256.Sum256(nil))
}

// BootAudit is emitted only after the changed boot profile has authenticated
// under a fresh TLS-bound report and quote.
type BootAudit struct {
	ManifestSHA256   string
	EnrollmentSHA256 string
	ExpectedPCR11    string
	ObservedPCR11    string
	ReleaseWithheld  bool
}

// AuditBoot checks the altered fixture's full reviewed enrollment. Its PCR 11
// must differ from the reviewer-signed release baseline.
func AuditBoot(ctx context.Context, conn net.Conn, options AttestOptions) (BootAudit, error) {
	defer conn.Close()
	altered, err := options.policy()
	if err != nil {
		return BootAudit{}, err
	}
	return auditBoot(ctx, conn, options, altered, options.verifier(altered))
}

func auditBoot(ctx context.Context, conn net.Conn, options AttestOptions, altered verification.Policy,
	verify func(openhcl.Evidence, openhcl.Challenges) error) (BootAudit, error) {
	plan := options.Approval.Plan
	if plan.BundleSHA256 != AuditBundleDigest() {
		return BootAudit{}, errors.New("boot audit requires an attestation-only approval")
	}
	if _, err := digest(altered.PCR11); err != nil || altered.PCR11 == plan.AuditBaselinePCR11 {
		return BootAudit{}, errors.New("changed PCR 11 reference must be valid and differ from the approved image")
	}
	var result BootAudit
	err := attestGuest(ctx, conn, options, verify, func(_ context.Context, _ *tls.Conn, a Approval, _ [32]byte) error {
		result = BootAudit{
			ManifestSHA256: a.Plan.ManifestSHA256, EnrollmentSHA256: a.Plan.EnrollmentSHA256,
			ExpectedPCR11: a.Plan.AuditBaselinePCR11, ObservedPCR11: altered.PCR11, ReleaseWithheld: true,
		}
		return nil
	})
	return result, err
}
