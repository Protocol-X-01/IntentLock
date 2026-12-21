// Copyright 2026 Protocol-X. See LICENSE.
package verification

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/go-attestation/attest"
	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	"github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/validate"
	"github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"

	"intentlock/azure-evidence/openhcl"
)

type Policy struct {
	Product                                                       string
	Chip, ReportID, Measurement, VCEKSHA256, AKSHA256, VMUniqueID string
	GuestPolicy                                                   uint64
	MinTCB                                                        uint64
	MinSVN                                                        uint32
	PermitProvisionalFirmware                                     bool
	PCR7, PCR10, PCR11                                            string
}

func decodeHex(name, value string, length int, nonzero bool) ([]byte, error) {
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != length || (nonzero && len(bytes.Trim(decoded, "\x00")) == 0) {
		return nil, fmt.Errorf("invalid %s", name)
	}
	return decoded, nil
}

type offlineCRL []byte

func (c offlineCRL) Get(string) ([]byte, error) { return c, nil }

func certificateDER(certificate []byte) ([]byte, error) {
	block, rest := pem.Decode(certificate)
	if block == nil {
		return certificate, nil
	}
	if block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected one VCEK certificate")
	}
	return block.Bytes, nil
}

func Verify(p Policy, boot, fresh, certificate, crl, quote, signature, snpNonce, quoteNonce []byte, now time.Time) error {
	if len(snpNonce) != 64 || len(quoteNonce) != 32 ||
		len(bytes.Trim(snpNonce, "\x00")) == 0 || len(bytes.Trim(quoteNonce, "\x00")) == 0 {
		return errors.New("invalid independent challenges")
	}
	if !slices.Contains([]string{"Milan", "Genoa", "Turin"}, p.Product) || p.VMUniqueID == "" || p.MinTCB == 0 || p.MinSVN == 0 {
		return errors.New("invalid enrollment policy")
	}
	allowed, err := abi.ParseSnpPolicy(p.GuestPolicy)
	if err != nil || allowed.Debug || allowed.MigrateMA {
		return errors.New("enrollment must forbid SNP debugging and migration agents")
	}
	chip, err := decodeHex("chip ID", p.Chip, 64, true)
	if err != nil {
		return err
	}
	id, err := decodeHex("report ID", p.ReportID, 32, true)
	if err != nil {
		return err
	}
	measurement, err := decodeHex("launch measurement", p.Measurement, 48, true)
	if err != nil {
		return err
	}
	certificate, err = certificateDER(certificate)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(certificate)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(certificate)) != p.VCEKSHA256 {
		return errors.New("VCEK certificate is invalid or not enrolled")
	}
	root, err := trust.GetDefaultRootCerts(p.Product)
	if err != nil {
		return err
	}
	list, err := x509.ParseRevocationList(crl)
	if err != nil || now.Before(list.ThisUpdate) || !now.Before(list.NextUpdate) ||
		list.CheckSignatureFrom(root.ProductCerts.Ark) != nil {
		return errors.New("AMD CRL is invalid or stale")
	}
	for _, entry := range list.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			return errors.New("enrolled VCEK is revoked")
		}
	}
	options := &verify.Options{
		Now: now, DisableCertFetching: true, CheckRevocations: true, Getter: offlineCRL(crl),
		TrustedRoots: map[string][]*trust.AMDRootCerts{p.Product: {root}},
	}
	minimum := kds.DecomposeTCBVersion(kds.TCBVersion(p.MinTCB))
	if minimum.BlSpl == 0 || minimum.SnpSpl == 0 || minimum.UcodeSpl == 0 {
		return errors.New("enrollment must set boot loader, SNP and microcode TCB floors")
	}
	zero := 0
	constraints := &validate.Options{
		VMPL: &zero, ChipID: chip, ReportID: id, Measurement: measurement, GuestPolicy: allowed,
		MinimumGuestSvn: p.MinSVN, MinimumTCB: minimum, MinimumLaunchTCB: minimum,
		PermitProvisionalFirmware: p.PermitProvisionalFirmware,
	}
	var anchored *rsa.PublicKey
	for i, raw := range [][]byte{boot, fresh} {
		report, claims, err := openhcl.Parse(raw)
		if err != nil {
			return err
		}
		info, err := abi.ParseSignerInfo(report.GetSignerInfo())
		if err != nil || info.SigningKey != abi.VcekReportSigner || info.MaskChipKey ||
			report.GetVersion() < 3 || report.GetVersion() > 5 || report.GetPolicy() != p.GuestPolicy ||
			kds.ProductLineFromFms(report.GetCpuid1EaxFms()) != p.Product {
			return errors.New("SNP format, signer, product or policy mismatch")
		}
		committed := kds.DecomposeTCBVersion(kds.TCBVersion(report.GetCommittedTcb()))
		if !kds.TCBPartsLE(minimum, committed) {
			return errors.New("SNP committed TCB is below the enrollment floor")
		}
		attestation := &sevsnp.Attestation{Report: report, CertificateChain: &sevsnp.CertificateChain{VcekCert: certificate}}
		if err := verify.SnpAttestation(attestation, options); err != nil {
			return err
		}
		if err := validate.SnpAttestation(attestation, constraints); err != nil {
			return err
		}
		if !claims.VM.SecureBoot || !claims.VM.TPMEnabled || claims.VM.ID != p.VMUniqueID {
			return errors.New("HCL VM identity or security settings mismatch")
		}
		key, err := claims.AttestationKey()
		if err != nil {
			return err
		}
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(der)) != p.AKSHA256 {
			return errors.New("HCL TPM key does not match enrollment")
		}
		if i == 0 {
			anchored = key
			continue
		}
		challenge, err := decodeHex("HCL challenge", claims.UserData, 64, true)
		if err != nil || !bytes.Equal(challenge, snpNonce) {
			return errors.New("fresh SNP report does not bind the verifier challenge")
		}
	}
	pcrs := make([]attest.PCR, 0, 3)
	for i, value := range []string{p.PCR7, p.PCR10, p.PCR11} {
		index := []int{7, 10, 11}[i]
		digest, err := decodeHex(fmt.Sprintf("PCR %d", index), value, sha256.Size, false)
		if err != nil {
			return err
		}
		pcrs = append(pcrs, attest.PCR{Index: index, Digest: digest, DigestAlg: crypto.SHA256})
	}
	if len(signature) != 262 || !bytes.Equal(signature[:6], []byte{0, 0x14, 0, 0x0b, 1, 0}) {
		return errors.New("expected one RSA-2048 SHA-256 TPM signature")
	}
	ak := attest.AKPublic{Public: anchored, Hash: crypto.SHA256}
	if err := ak.Verify(attest.Quote{Quote: quote, Signature: signature}, pcrs, quoteNonce); err != nil {
		return errors.New("TPM quote signature, nonce or enrolled PCRs do not match")
	}
	for _, pcr := range pcrs {
		if !pcr.QuoteVerified() {
			return errors.New("quote did not cover all enrolled PCRs")
		}
	}
	return nil
}
