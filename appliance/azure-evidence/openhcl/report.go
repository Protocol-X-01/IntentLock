// Copyright 2026 Protocol-X. See LICENSE.
package openhcl

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math/big"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/proto/sevsnp"
)

const MaxEnvelopeSize = 8192

const (
	reportStart = 32
	reportEnd   = reportStart + abi.ReportSize
	claimsStart = reportEnd + 20
)

// Claims contains the runtime values relevant to witness attestation.
type Claims struct {
	Keys []struct {
		ID       string `json:"kid"`
		Type     string `json:"kty"`
		Exponent string `json:"e"`
		Modulus  string `json:"n"`
	} `json:"keys"`
	UserData string `json:"user-data"`
	VM       struct {
		SecureBoot bool   `json:"secure-boot"`
		TPMEnabled bool   `json:"tpm-enabled"`
		ID         string `json:"vmUniqueId"`
	} `json:"vm-configuration"`
}

// Parse checks structure and claim-to-report digest binding. The verifier must
// authenticate the SNP signature and evaluate the enrollment separately.
func Parse(raw []byte) (*sevsnp.Report, Claims, error) {
	var claims Claims
	if len(raw) < claimsStart || len(raw) > MaxEnvelopeSize || string(raw[:4]) != "HCLA" {
		return nil, claims, errors.New("invalid HCL envelope")
	}
	if binary.LittleEndian.Uint32(raw[reportEnd+8:]) != 2 || binary.LittleEndian.Uint32(raw[reportEnd+12:]) != 1 {
		return nil, claims, errors.New("expected SNP and SHA-256 HCL claims")
	}
	size := binary.LittleEndian.Uint32(raw[reportEnd+16:])
	if size == 0 || size > uint32(len(raw)-claimsStart) {
		return nil, claims, errors.New("invalid HCL claims length")
	}
	wire := raw[reportStart:reportEnd]
	if err := abi.ValidateReportFormat(wire); err != nil {
		return nil, claims, err
	}
	report, err := abi.ReportToProto(wire)
	if err != nil {
		return nil, claims, err
	}
	body := raw[claimsStart : claimsStart+int(size)]
	hash := sha256.Sum256(body)
	var expected [64]byte
	copy(expected[:], hash[:])
	if !bytes.Equal(report.GetReportData(), expected[:]) {
		return nil, claims, errors.New("HCL claims digest does not match REPORT_DATA")
	}
	if err := json.Unmarshal(body, &claims); err != nil {
		return nil, claims, fmt.Errorf("invalid HCL claims: %w", err)
	}
	return report, claims, nil
}

func (c Claims) AttestationKey() (*rsa.PublicKey, error) {
	var key *rsa.PublicKey
	for _, entry := range c.Keys {
		if entry.ID != "HCLAkPub" {
			continue
		}
		if key != nil || entry.Type != "RSA" || entry.Exponent != "AQAB" {
			return nil, errors.New("unexpected or duplicate HCL attestation key")
		}
		modulus, err := base64.RawURLEncoding.Strict().DecodeString(entry.Modulus)
		if err != nil || len(modulus) != 256 || modulus[0] < 128 || modulus[255]&1 == 0 {
			return nil, errors.New("expected an RSA-2048 TPM attestation key")
		}
		key = &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: 65537}
	}
	if key == nil {
		return nil, errors.New("HCL attestation key missing")
	}
	return key, nil
}
