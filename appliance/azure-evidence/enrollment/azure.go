// Copyright 2026 Protocol-X. See LICENSE.
package enrollment

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"

	t "github.com/google/go-tpm/legacy/tpm2"
	u "github.com/google/go-tpm/tpmutil"
)

const platformAK u.Handle = 0x81000003

type AzureReceipt struct {
	Witness          Receipt
	AKCertification  []byte
	AKSignature      []byte
	RuntimeQuote     []byte
	RuntimeSignature []byte
}

type AzureIdentity struct {
	Identity
	Firmware uint64
}

func azureChallenge(label string, nonce [32]byte) []byte {
	value := sha256.Sum256(append([]byte("IntentLock/AzureWitnessEnrollment/v1/"+label+"\x00"), nonce[:]...))
	return value[:]
}

// EnrollAzure creates the witness in the approved running guest and asks the
// OpenHCL platform AK to certify the witness AK before persisting new objects.
func EnrollAzure(rw io.ReadWriter, pcr, nonce [32]byte, c Credentials) (AzureReceipt, error) {
	if len(c.Owner) != 0 {
		return AzureReceipt{}, errors.New("Azure enrollment requires the default OpenHCL owner authorization")
	}
	var out AzureReceipt
	proof, err := enroll(rw, pcr, nonce, c, true, func(ak u.Handle) error {
		raw, signature, err := t.Quote(rw, ak, string(c.AK[:]), "", azureChallenge("runtime", nonce), selection, t.AlgNull)
		if err != nil {
			return fmt.Errorf("quote live witness PCRs: %w", err)
		}
		ad, err := t.DecodeAttestationData(raw)
		if err != nil || !matchesRuntime(ad, pcr, nonce) {
			return errors.New("running PCRs do not match the approved witness composite")
		}
		wire, err := signature.Encode()
		if err != nil {
			return err
		}
		out.RuntimeQuote, out.RuntimeSignature = raw, wire
		out.AKCertification, out.AKSignature, err = t.CertifyEx(rw, string(c.AK[:]), "", ak, platformAK,
			azureChallenge("ak", nonce), t.SigScheme{Alg: t.AlgRSASSA, Hash: t.AlgSHA256})
		if err != nil {
			return fmt.Errorf("OpenHCL certification of witness AK: %w", err)
		}
		return nil
	})
	if err != nil {
		return AzureReceipt{}, err
	}
	out.Witness = proof
	return out, nil
}

func matchesRuntime(ad *t.AttestationData, pcr, nonce [32]byte) bool {
	return matchesAzureQuote(ad, pcr, azureChallenge("runtime", nonce))
}

func matchesAzureQuote(ad *t.AttestationData, pcr [32]byte, challenge []byte) bool {
	if ad.Type != t.TagAttestQuote || ad.ClockInfo.Safe != 1 || !bytes.Equal(ad.ExtraData, challenge) {
		return false
	}
	q := ad.AttestedQuoteInfo
	return q.PCRSelection.Hash == selection.Hash && slices.Equal(q.PCRSelection.PCRs, selection.PCRs) &&
		bytes.Equal(q.PCRDigest, pcr[:])
}

func VerifyAzureEnrollmentPCRs(raw, sig []byte, pcr, challenge [32]byte, platform *rsa.PublicKey) error {
	refused := errors.New("OpenHCL witness enrollment PCR quote refused")
	if platform == nil || platform.Size() != 256 || len(sig) != 262 ||
		!bytes.Equal(sig[:6], []byte{0, 0x14, 0, 0x0b, 1, 0}) {
		return refused
	}
	q, err := canonicalAttestation(raw)
	if err != nil || !matchesAzureQuote(q, pcr, challenge[:]) {
		return refused
	}
	digest := sha256.Sum256(raw)
	if rsa.VerifyPKCS1v15(platform, crypto.SHA256, digest[:], sig[6:]) != nil {
		return refused
	}
	return nil
}

func canonicalAttestation(raw []byte) (*t.AttestationData, error) {
	ad, err := t.DecodeAttestationData(raw)
	if err != nil {
		return nil, err
	}
	wire, err := ad.Encode()
	if err != nil || !bytes.Equal(wire, raw) {
		return nil, errors.New("invalid attestation encoding")
	}
	return ad, nil
}

func qualifiedWire(name t.Name) []byte {
	value, err := name.Encode()
	if err != nil || len(value) < 2 {
		return nil
	}
	return value[2:]
}

// VerifyAzure links the returned identity to the already authenticated
// OpenHCL platform key and verifies the current witness PCR quote.
func VerifyAzure(r AzureReceipt, pcr, nonce [32]byte, platform *rsa.PublicKey) (AzureIdentity, error) {
	refused := errors.New("invalid Azure witness TPM certification")
	policy, err := PolicyDigest(pcr)
	if err != nil || platform == nil || platform.Size() != 256 {
		return AzureIdentity{}, refused
	}
	identity, err := Verify(r.Witness, nonce, policy)
	if err != nil {
		return AzureIdentity{}, err
	}
	ak, key, err := parseKey(r.Witness.AKPublic, template(nil, true))
	if err != nil {
		return AzureIdentity{}, refused
	}
	name, err := ak.Name()
	if err != nil {
		return AzureIdentity{}, refused
	}
	cert, err := canonicalAttestation(r.AKCertification)
	if err != nil || cert.Type != t.TagAttestCertify || !bytes.Equal(cert.ExtraData, azureChallenge("ak", nonce)) ||
		!bytes.Equal(qualifiedWire(cert.AttestedCertifyInfo.Name), qualifiedWire(name)) ||
		!bytes.Equal(qualifiedWire(cert.AttestedCertifyInfo.QualifiedName), r.Witness.AKQualified) ||
		len(r.AKSignature) != 262 || !bytes.Equal(r.AKSignature[:6], []byte{0, 0x14, 0, 0x0b, 1, 0}) {
		return AzureIdentity{}, refused
	}
	d := sha256.Sum256(r.AKCertification)
	if err := rsa.VerifyPKCS1v15(platform, crypto.SHA256, d[:], r.AKSignature[6:]); err != nil {
		return AzureIdentity{}, refused
	}
	q, err := canonicalAttestation(r.RuntimeQuote)
	if err != nil || !matchesRuntime(q, pcr, nonce) || !bytes.Equal(qualifiedWire(q.QualifiedSigner), r.Witness.AKQualified) {
		return AzureIdentity{}, refused
	}
	buf := bytes.NewBuffer(r.RuntimeSignature)
	sig, err := t.DecodeSignature(buf)
	d = sha256.Sum256(r.RuntimeQuote)
	if err != nil || buf.Len() != 0 || sig.Alg != t.AlgECDSA || sig.ECC.HashAlg != t.AlgSHA256 ||
		!ecdsa.Verify(key, d[:], sig.ECC.R, sig.ECC.S) {
		return AzureIdentity{}, refused
	}
	return AzureIdentity{Identity: identity, Firmware: q.FirmwareVersion}, nil
}
