// Copyright 2026 Protocol-X. See LICENSE.
package provision

import (
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"intentlock/azure-evidence/verification"
)

const approvalDomain = "IntentLock/AzureRelease/v2\x00"
const auditDomain = "IntentLock/AzureBootAudit/v1\x00"
const inventoryDomain = "IntentLock/AzureInventory/v1\x00"
const enrollmentDomain = "IntentLock/AzureWitnessEnrollment/v2\x00"

type Plan struct {
	ManifestSHA256      string
	EnrollmentSHA256    string
	BundleSHA256        string
	Witness             string
	Expires             int64
	EnrollWitness       bool                         `json:",omitempty"`
	LedgerHead          string                       `json:",omitempty"`
	AuditBaselinePCR11  string                       `json:",omitempty"`
	WitnessPCRComposite string                       `json:",omitempty"`
	Continuity          *verification.ContinuityPins `json:",omitempty"`
}

type Approval struct {
	Plan      Plan
	Signature []byte
}

func digest(value string) ([32]byte, error) {
	if len(value) != 64 {
		return [32]byte{}, errors.New("invalid approval digest")
	}
	raw, err := hex.DecodeString(value)
	if err != nil || hex.EncodeToString(raw) != value || [32]byte(raw) == [32]byte{} {
		return [32]byte{}, errors.New("invalid approval digest")
	}
	return [32]byte(raw), nil
}

func (p Plan) message(now time.Time) ([]byte, error) {
	for _, field := range []string{p.ManifestSHA256, p.EnrollmentSHA256, p.BundleSHA256} {
		if _, err := digest(field); err != nil {
			return nil, err
		}
	}
	domain := approvalDomain
	audit := p.BundleSHA256 == AuditBundleDigest()
	if !audit && p.AuditBaselinePCR11 != "" {
		return nil, errors.New("baseline PCR 11 is only permitted in a boot audit approval")
	}
	if !p.EnrollWitness && p.WitnessPCRComposite != "" {
		return nil, errors.New("witness PCR composite requires a witness enrollment approval")
	}
	if p.Continuity != nil {
		if p.attestationOnly() || p.EnrollWitness {
			return nil, errors.New("continuity pins require a credential release approval")
		}
		for _, pin := range []string{p.Continuity.Enrollment, p.Continuity.Instance} {
			if _, err := digest(pin); err != nil {
				return nil, err
			}
		}
	}
	if p.attestationOnly() || p.EnrollWitness {
		if p.LedgerHead != "" {
			return nil, errors.New("ledger head is only permitted in a credential release approval")
		}
	} else if p.LedgerHead != "empty" {
		if _, err := digest(p.LedgerHead); err != nil {
			return nil, errors.New("release requires an independently pinned ledger head or explicit empty initialization")
		}
	}
	if p.EnrollWitness {
		domain = enrollmentDomain
		if p.Witness != "" || p.attestationOnly() {
			return nil, errors.New("invalid witness enrollment approval")
		}
		if _, err := digest(p.WitnessPCRComposite); err != nil {
			return nil, errors.New("witness enrollment requires an independently approved PCR composite")
		}
	} else if audit {
		domain = auditDomain
		if _, err := digest(p.AuditBaselinePCR11); err != nil || p.Witness != "" {
			return nil, errors.New("boot audit requires a baseline PCR 11 and omits the witness key")
		}
	} else if p.BundleSHA256 == InventoryBundleDigest() {
		domain = inventoryDomain
		if p.Witness != "" {
			return nil, errors.New("inventory approval must omit the witness key")
		}
	} else {
		if len(p.Witness) != 66 {
			return nil, errors.New("invalid witness key pin")
		}
		witness, err := hex.DecodeString(p.Witness)
		if err != nil || hex.EncodeToString(witness) != p.Witness {
			return nil, errors.New("invalid witness key pin")
		}
		if x, _ := elliptic.UnmarshalCompressed(elliptic.P256(), witness); x == nil {
			return nil, errors.New("invalid witness key pin")
		}
	}
	if p.Expires <= now.Unix() || p.Expires > now.Add(24*time.Hour).Unix() {
		return nil, errors.New("approval is expired or its lifetime exceeds 24 hours")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return append([]byte(domain), raw...), nil
}

func Sign(plan Plan, key ed25519.PrivateKey, now time.Time) (Approval, error) {
	if len(key) != ed25519.PrivateKeySize {
		return Approval{}, errors.New("invalid reviewer signing key")
	}
	message, err := plan.message(now)
	if err != nil {
		return Approval{}, err
	}
	return Approval{Plan: plan, Signature: ed25519.Sign(key, message)}, nil
}

func authorize(a Approval, reviewer ed25519.PublicKey, now time.Time) ([32]byte, error) {
	message, err := a.Plan.message(now)
	if err != nil {
		return [32]byte{}, err
	}
	if len(reviewer) != ed25519.PublicKeySize || !ed25519.Verify(reviewer, message, a.Signature) {
		return [32]byte{}, errors.New("release plan signature is not trusted")
	}
	return sha256.Sum256(message), nil
}
