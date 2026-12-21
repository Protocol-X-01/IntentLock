// Copyright 2026 Protocol-X. See LICENSE.
package provision

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"time"

	"intentlock/azure-evidence/openhcl"
	"intentlock/azure-evidence/verification"
)

var ErrInventoryOnly = errors.New("enrollment inventory submitted without staging")

const InventoryLimit = 48 << 10

func InventoryBundleDigest() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte("IntentLock/AzureInventory/NoRelease/v1")))
}

func (p Plan) attestationOnly() bool {
	return p.BundleSHA256 == AuditBundleDigest() || p.BundleSHA256 == InventoryBundleDigest()
}

// InventoryCapture is an unauthenticated guest response paired with trusted
// relying-party challenges. Keep the entire file in verifier custody.
type InventoryCapture struct {
	ApprovalSHA256 string
	CollectedAt    int64
	Challenges     openhcl.Challenges
	Evidence       openhcl.Evidence
	UnverifiedHint verification.EndorsementHint
}

func ParseInventoryPolicy(raw []byte) (verification.InventoryPolicy, error) {
	var policy verification.InventoryPolicy
	if len(raw) == 0 || len(raw) > 8192 {
		return policy, errors.New("invalid inventory policy size")
	}
	if err := json.Unmarshal(raw, &policy, json.RejectUnknownMembers(true)); err != nil {
		return policy, err
	}
	return policy, policy.Validate()
}

// CaptureInventory accepts no secret callbacks. It uses a reviewer-authorized
// TLS session to capture nonce-bound evidence for later independent validation.
func CaptureInventory(ctx context.Context, conn net.Conn, options AttestOptions) (InventoryCapture, error) {
	defer conn.Close()
	if _, err := ParseInventoryPolicy(options.Enrollment); err != nil {
		return InventoryCapture{}, err
	}
	if options.Approval.Plan.BundleSHA256 != InventoryBundleDigest() {
		return InventoryCapture{}, errors.New("capture requires an inventory approval")
	}
	var capture InventoryCapture
	err := attestGuest(ctx, conn, options, func(e openhcl.Evidence, ch openhcl.Challenges) error {
		hint, err := verification.InventoryEndorsementHint(e.Boot)
		if err != nil {
			return err
		}
		capture.Challenges = ch
		capture.Evidence = e
		capture.UnverifiedHint = hint
		return nil
	}, func(_ context.Context, _ *tls.Conn, _ Approval, id [32]byte) error {
		capture.CollectedAt = time.Now().Unix()
		capture.ApprovalSHA256 = fmt.Sprintf("%x", id)
		return nil
	})
	if err != nil {
		return InventoryCapture{}, err
	}
	return capture, nil
}

// AuthenticateInventory verifies the signed bootstrap reference and
// authenticates candidate identity under the original TLS-bound challenges.
// The caller must read capture from the trusted relying party's private store.
func AuthenticateInventory(capture InventoryCapture, approval Approval, reviewer ed25519.PublicKey,
	profile, certificate, crl []byte, now time.Time) (verification.Policy, error) {
	id, err := authorize(approval, reviewer, now)
	if err != nil || approval.Plan.BundleSHA256 != InventoryBundleDigest() ||
		capture.ApprovalSHA256 != fmt.Sprintf("%x", id) || capture.CollectedAt <= 0 ||
		capture.CollectedAt > now.Unix() || capture.CollectedAt < now.Add(-30*time.Minute).Unix() {
		return verification.Policy{}, errors.New("inventory capture is stale or not bound to this approval")
	}
	expected, _ := digest(approval.Plan.EnrollmentSHA256)
	if sha256.Sum256(profile) != expected {
		return verification.Policy{}, errors.New("inventory profile does not match the signed approval")
	}
	if len(certificate) == 0 || len(certificate) > 16<<10 || len(crl) == 0 || len(crl) > 1<<20 {
		return verification.Policy{}, errors.New("invalid inventory endorsements size")
	}
	p, err := ParseInventoryPolicy(profile)
	if err != nil {
		return verification.Policy{}, err
	}
	return verification.VerifyInventory(p, capture.Evidence, capture.Challenges, certificate, crl, now)
}
