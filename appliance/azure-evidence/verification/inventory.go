// Copyright 2026 Protocol-X. See LICENSE.
package verification

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"

	"intentlock/azure-evidence/openhcl"
)

// InventoryPolicy contains only values approved independently of the newcomer.
type InventoryPolicy struct {
	Product, Measurement, VMUniqueID string
	GuestPolicy, MinTCB              uint64
	MinSVN                           uint32
	PermitProvisionalFirmware        bool
	PCR7, PCR10, PCR11               string
}

func (p InventoryPolicy) Validate() error {
	if !slices.Contains([]string{"Milan", "Genoa", "Turin"}, p.Product) || p.VMUniqueID == "" || p.MinSVN == 0 {
		return errors.New("invalid independent Azure boot identity or SVN floor")
	}
	policy, err := abi.ParseSnpPolicy(p.GuestPolicy)
	if err != nil || policy.Debug || policy.MigrateMA {
		return errors.New("inventory policy must forbid SNP debugging and migration agents")
	}
	minimum := kds.DecomposeTCBVersion(kds.TCBVersion(p.MinTCB))
	if minimum.BlSpl == 0 || minimum.SnpSpl == 0 || minimum.UcodeSpl == 0 {
		return errors.New("inventory policy must set boot loader, SNP and microcode TCB floors")
	}
	if _, err := decodeHex("independent launch measurement", p.Measurement, 48, true); err != nil {
		return err
	}
	for i, digest := range []string{p.PCR7, p.PCR10, p.PCR11} {
		if _, err := decodeHex(fmt.Sprintf("independent PCR %d", []int{7, 10, 11}[i]), digest, 32, i == 2); err != nil {
			return err
		}
	}
	return nil
}

// EndorsementHint is untrusted input for obtaining a candidate endorsement.
// It is never an enrollment or authority to perform a network request.
type EndorsementHint struct {
	Product     string
	Chip        string
	ReportedTCB uint64
}

func InventoryEndorsementHint(raw []byte) (EndorsementHint, error) {
	report, _, err := openhcl.Parse(raw)
	if err != nil {
		return EndorsementHint{}, err
	}
	return EndorsementHint{
		Product:     kds.ProductLineFromFms(report.GetCpuid1EaxFms()),
		Chip:        hex.EncodeToString(report.GetChipId()),
		ReportedTCB: report.GetReportedTcb(),
	}, nil
}

// VerifyInventory authenticates the observed hardware fields and only then
// returns the candidate full enrollment. Measurements and VM identity come
// exclusively from the previously approved inventory policy.
func VerifyInventory(p InventoryPolicy, e openhcl.Evidence, ch openhcl.Challenges, certificate, crl []byte, now time.Time) (Policy, error) {
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	report, claims, err := openhcl.Parse(e.Boot)
	if err != nil {
		return Policy{}, err
	}
	key, err := claims.AttestationKey()
	if err != nil {
		return Policy{}, err
	}
	spki, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return Policy{}, err
	}
	der, err := certificateDER(certificate)
	if err != nil {
		return Policy{}, err
	}
	candidate := Policy{
		Product: p.Product, Measurement: p.Measurement, VMUniqueID: p.VMUniqueID,
		GuestPolicy: p.GuestPolicy, MinTCB: p.MinTCB, MinSVN: p.MinSVN,
		PermitProvisionalFirmware: p.PermitProvisionalFirmware, PCR7: p.PCR7, PCR10: p.PCR10, PCR11: p.PCR11,
		Chip: hex.EncodeToString(report.GetChipId()), ReportID: hex.EncodeToString(report.GetReportId()),
		AKSHA256: fmt.Sprintf("%x", sha256.Sum256(spki)), VCEKSHA256: fmt.Sprintf("%x", sha256.Sum256(der)),
	}
	if err := Verify(candidate, e.Boot, e.Fresh, der, crl, e.Quote, e.Signature, ch.SNP[:], ch.TPM[:], now); err != nil {
		return Policy{}, err
	}
	return candidate, nil
}
