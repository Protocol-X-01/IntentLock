// Copyright 2026 Protocol-X. See LICENSE.
package enrollment

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	t "github.com/google/go-tpm/legacy/tpm2"
	m "github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpmutil"
)

const (
	witnessHandle tpmutil.Handle = 0x81010070
	akHandle      tpmutil.Handle = 0x81010071
	ledgerIndex   tpmutil.Handle = 0x01500070
	ledgerFlags                  = t.AttrAuthRead | t.AttrAuthWrite | t.AttrNoDA | 0x40
)

var selection = t.PCRSelection{Hash: t.AlgSHA256, PCRs: []int{0, 2, 4, 7, 10, 11}}

type Credentials struct {
	Owner   []byte
	Witness [32]byte
	AK      [32]byte
	Ledger  [32]byte
}

// Receipt contains public TPM evidence. The AK still requires an independent
// trust anchor, and the PCR policy must come from an independent reference.
type Receipt struct {
	Version       int
	WitnessPublic []byte
	AKPublic      []byte
	AKQualified   []byte
	CreationData  []byte
	Certification []byte
	Signature     []byte
}

type Identity struct {
	Witness   string
	AK        string
	Qualified string
	AKSPKI    string
	Policy    string
}

func template(policy []byte, restricted bool) t.Public {
	flags := t.FlagSignerDefault | t.FlagNoDA
	if !restricted {
		flags &^= t.FlagRestricted | t.FlagUserWithAuth
	}
	return t.Public{
		Type: t.AlgECC, NameAlg: t.AlgSHA256, Attributes: flags, AuthPolicy: policy,
		ECCParameters: &t.ECCParams{CurveID: t.CurveNISTP256,
			Sign: &t.SigScheme{Alg: t.AlgECDSA, Hash: t.AlgSHA256}},
	}
}

// PolicyDigest computes the policy offline for the independently reviewed
// composite. PolicyPassword and PolicyAuthValue use the same policy digest.
func PolicyDigest(pcr [32]byte) ([32]byte, error) {
	if pcr == ([32]byte{}) {
		return [32]byte{}, errors.New("empty PCR reference")
	}
	p, err := m.NewPolicyCalculator(m.TPMAlgSHA256)
	if err != nil {
		return [32]byte{}, err
	}
	var indices []uint
	for _, index := range selection.PCRs {
		indices = append(indices, uint(index))
	}
	check := m.PolicyPCR{
		PcrDigest: m.TPM2BDigest{Buffer: pcr[:]},
		Pcrs: m.TPMLPCRSelection{PCRSelections: []m.TPMSPCRSelection{{
			Hash: m.TPMAlgSHA256, PCRSelect: m.PCClientCompatible.PCRs(indices...),
		}}},
	}
	if err := check.Update(p); err != nil {
		return [32]byte{}, err
	}
	if err := (m.PolicyAuthValue{}).Update(p); err != nil {
		return [32]byte{}, err
	}
	return [32]byte(p.Hash().Digest), nil
}

func pcrPolicy(rw io.ReadWriter, pcr [32]byte) ([]byte, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	s, _, err := t.StartAuthSession(rw, t.HandleNull, t.HandleNull, nonce[:], nil, t.SessionTrial, t.AlgNull, t.AlgSHA256)
	if err != nil {
		return nil, err
	}
	defer t.FlushContext(rw, s)
	if err := t.PolicyPCR(rw, s, pcr[:], selection); err != nil {
		return nil, err
	}
	if err := t.PolicyPassword(rw, s); err != nil {
		return nil, err
	}
	return t.PolicyGetDigest(rw, s)
}

type candidate struct {
	handle                         tpmutil.Handle
	public, creation, creationHash []byte
	ticket                         t.Ticket
}

func primary(rw io.ReadWriter, owner, auth []byte, role string, public t.Public) (candidate, error) {
	// TPM primaries are reproducible for a given seed and template. Include a
	// domain-separated input derived from the random authorization value so
	// retries with a different value cannot match an existing public key.
	unique := hmac.New(sha256.New, auth)
	_, _ = unique.Write([]byte("IntentLock/WitnessEnrollment/v1/" + role))
	public.ECCParameters.Point.XRaw = unique.Sum(nil)
	defer clear(public.ECCParameters.Point.XRaw)
	h, p, creation, digest, ticket, _, err := t.CreatePrimaryEx(rw, t.HandleOwner, t.PCRSelection{}, string(owner), string(auth), public)
	return candidate{h, p, creation, digest, ticket}, err
}

func missing(err error) bool {
	var handle t.HandleError
	return errors.As(err, &handle) && handle.Code == t.RCHandle && handle.Handle == 1
}

func checkPersistent(rw io.ReadWriter, handle tpmutil.Handle, expected []byte) (bool, error) {
	p, _, _, err := t.ReadPublic(rw, handle)
	if missing(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	raw, err := p.Encode()
	if err != nil || !bytes.Equal(raw, expected) {
		return false, fmt.Errorf("persistent TPM handle %#x is already occupied by a different key", handle)
	}
	return true, nil
}

func checkLedger(rw io.ReadWriter, auth []byte) (bool, error) {
	p, err := t.NVReadPublic(rw, ledgerIndex)
	if missing(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if p.NVIndex != ledgerIndex || p.Attributes&^t.AttrWritten != ledgerFlags ||
		p.NameAlg != t.AlgSHA256 || p.DataSize != 32 || len(p.AuthPolicy) != 0 {
		return false, errors.New("TPM ledger index has a different public template")
	}
	device := transport.FromReadWriter(rw)
	pub, err := (m.NVReadPublic{NVIndex: m.TPMHandle(ledgerIndex)}).Execute(device)
	if err != nil {
		return false, err
	}
	name := pub.NVName
	read, err := (m.NVRead{
		AuthHandle: m.AuthHandle{Handle: m.TPMHandle(ledgerIndex), Name: name, Auth: m.PasswordAuth(auth)},
		NVIndex:    m.NamedHandle{Handle: m.TPMHandle(ledgerIndex), Name: name},
		Size:       32,
	}).Execute(device)
	if p.Attributes&t.AttrWritten == 0 && errors.Is(err, m.TPMRCNVUninitialized) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("TPM ledger authorization check: %w", err)
	}
	if p.Attributes&t.AttrWritten == 0 || len(read.Data.Buffer) != 32 {
		return false, errors.New("TPM ledger state changed during enrollment")
	}
	return true, nil
}

// Enroll requires exclusive access to a TPM in a trusted maintenance boot and
// an independently recorded authorization to create a new witness. Only that
// pending enrollment can resume with the same inputs after interruption.
func Enroll(rw io.ReadWriter, pcr, nonce [32]byte, c Credentials) (Receipt, error) {
	return enroll(rw, pcr, nonce, c, true, nil)
}

// Check verifies an enrolled witness without modifying persistent TPM state.
func Check(rw io.ReadWriter, pcr, nonce [32]byte, c Credentials) (Receipt, error) {
	return enroll(rw, pcr, nonce, c, false, nil)
}

func enroll(rw io.ReadWriter, pcr, nonce [32]byte, c Credentials, create bool,
	certify func(tpmutil.Handle) error) (Receipt, error) {
	var zero [32]byte
	if pcr == zero || nonce == zero || len(c.Owner) > 32 ||
		c.Witness == zero || c.AK == zero || c.Ledger == zero ||
		c.Witness == c.AK || c.Ledger == c.AK || c.Ledger == c.Witness ||
		bytes.Equal(c.Owner, c.Witness[:]) || bytes.Equal(c.Owner, c.AK[:]) || bytes.Equal(c.Owner, c.Ledger[:]) {
		return Receipt{}, errors.New("invalid enrollment reference or credentials")
	}
	policy, err := pcrPolicy(rw, pcr)
	if err != nil {
		return Receipt{}, fmt.Errorf("construct TPM PCR policy: %w", err)
	}
	expected, err := PolicyDigest(pcr)
	if err != nil || !bytes.Equal(policy, expected[:]) {
		return Receipt{}, errors.New("TPM policy differs from the independently computed profile")
	}
	ak, err := primary(rw, c.Owner, c.AK[:], "ak", template(nil, true))
	if err != nil {
		return Receipt{}, fmt.Errorf("create attestation primary: %w", err)
	}
	defer t.FlushContext(rw, ak.handle)
	witness, err := primary(rw, c.Owner, c.Witness[:], "signer", template(policy, false))
	if err != nil {
		return Receipt{}, fmt.Errorf("create policy-bound witness primary: %w", err)
	}
	defer t.FlushContext(rw, witness.handle)
	akExists, err := checkPersistent(rw, akHandle, ak.public)
	if err != nil {
		return Receipt{}, err
	}
	witnessExists, err := checkPersistent(rw, witnessHandle, witness.public)
	if err != nil {
		return Receipt{}, err
	}
	ledgerExists, err := checkLedger(rw, c.Ledger[:])
	if err != nil {
		return Receipt{}, err
	}
	// The ledger is always the last object created. Its presence beside a
	// missing key can indicate external deletion or rollback.
	if ledgerExists && (!akExists || !witnessExists) || witnessExists && !akExists {
		return Receipt{}, errors.New("inconsistent TPM enrollment state")
	}
	if !create && (!akExists || !witnessExists || !ledgerExists) {
		return Receipt{}, errors.New("enrolled TPM witness state is missing")
	}

	akSigner := ak.handle
	if akExists {
		akSigner = akHandle
	}
	_, _, qualified, err := t.ReadPublic(rw, akSigner)
	if err != nil {
		return Receipt{}, fmt.Errorf("read attestation key qualified name: %w", err)
	}
	report, signature, err := t.CertifyCreation(rw, string(c.AK[:]), witness.handle, akSigner,
		challenge(nonce), witness.creationHash, t.SigScheme{Alg: t.AlgECDSA, Hash: t.AlgSHA256}, witness.ticket)
	if err != nil {
		return Receipt{}, fmt.Errorf("certify witness creation: %w", err)
	}
	r := Receipt{
		Version: 1, WitnessPublic: witness.public, AKPublic: ak.public, AKQualified: qualified,
		CreationData: witness.creation, Certification: report, Signature: signature,
	}
	if _, err := Verify(r, nonce, expected); err != nil {
		return Receipt{}, fmt.Errorf("check TPM creation evidence: %w", err)
	}
	if certify != nil {
		if err := certify(ak.handle); err != nil {
			return Receipt{}, err
		}
	}
	for _, key := range []struct {
		exists bool
		src    candidate
		dst    tpmutil.Handle
	}{{akExists, ak, akHandle}, {witnessExists, witness, witnessHandle}} {
		if !key.exists {
			if err := t.EvictControl(rw, string(c.Owner), t.HandleOwner, key.src.handle, key.dst); err != nil {
				return Receipt{}, fmt.Errorf("persist TPM key %#x: %w", key.dst, err)
			}
		}
		if ok, err := checkPersistent(rw, key.dst, key.src.public); err != nil || !ok {
			return Receipt{}, fmt.Errorf("TPM key %#x failed readback", key.dst)
		}
	}
	if !ledgerExists {
		public := t.NVPublic{NVIndex: ledgerIndex, NameAlg: t.AlgSHA256, Attributes: ledgerFlags, DataSize: 32}
		owner := t.AuthCommand{Session: t.HandlePasswordSession, Auth: c.Owner, Attributes: t.AttrContinueSession}
		if err := t.NVDefineSpaceEx(rw, t.HandleOwner, string(c.Ledger[:]), public, owner); err != nil {
			return Receipt{}, fmt.Errorf("define TPM witness ledger: %w", err)
		}
	}
	if ok, err := checkLedger(rw, c.Ledger[:]); err != nil || !ok {
		return Receipt{}, fmt.Errorf("TPM ledger failed readback: %v", err)
	}
	return r, nil
}

func challenge(nonce [32]byte) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte("IntentLock/WitnessCreation/v1\x00"))
	_, _ = h.Write(nonce[:])
	return h.Sum(nil)
}

// Verify checks the complete TPM proof against a fresh reviewer nonce and the
// independently approved TPM policy digest. The caller must authenticate the
// returned AK identity and qualified name against the intended TPM.
func Verify(r Receipt, nonce, policy [32]byte) (Identity, error) {
	refused := errors.New("invalid TPM witness certification")
	var zero [32]byte
	if nonce == zero || policy == zero || r.Version != 1 || len(r.AKQualified) != 34 {
		return Identity{}, refused
	}
	witness, wk, err := parseKey(r.WitnessPublic, template(policy[:], false))
	if err != nil {
		return Identity{}, refused
	}
	_, ak, err := parseKey(r.AKPublic, template(nil, true))
	if err != nil || wk.Equal(ak) {
		return Identity{}, refused
	}
	ad, err := t.DecodeAttestationData(r.Certification)
	if err != nil || ad.Type != t.TagAttestCreation || !bytes.Equal(ad.ExtraData, challenge(nonce)) {
		return Identity{}, refused
	}
	encoded, err := ad.Encode()
	if err != nil || !bytes.Equal(encoded, r.Certification) {
		return Identity{}, refused
	}
	qualified, err := ad.QualifiedSigner.Encode()
	if err != nil || len(qualified) != 36 || !bytes.Equal(qualified[2:], r.AKQualified) {
		return Identity{}, refused
	}
	name, err := witness.Name()
	if err != nil {
		return Identity{}, refused
	}
	expected, err := name.Encode()
	if err != nil {
		return Identity{}, refused
	}
	actual, err := ad.AttestedCreationInfo.Name.Encode()
	creationHash := sha256.Sum256(r.CreationData)
	if err != nil || !bytes.Equal(expected, actual) ||
		!bytes.Equal(ad.AttestedCreationInfo.OpaqueDigest, creationHash[:]) {
		return Identity{}, refused
	}
	b := bytes.NewBuffer(r.Signature)
	sig, err := t.DecodeSignature(b)
	digest := sha256.Sum256(r.Certification)
	if err != nil || b.Len() != 0 || sig.Alg != t.AlgECDSA || sig.ECC.HashAlg != t.AlgSHA256 ||
		!ecdsa.Verify(ak, digest[:], sig.ECC.R, sig.ECC.S) {
		return Identity{}, refused
	}
	spki, err := x509.MarshalPKIXPublicKey(ak)
	if err != nil {
		return Identity{}, refused
	}
	return Identity{
		Witness:   hex.EncodeToString(elliptic.MarshalCompressed(wk.Curve, wk.X, wk.Y)),
		AK:        hex.EncodeToString(elliptic.MarshalCompressed(ak.Curve, ak.X, ak.Y)),
		Qualified: hex.EncodeToString(r.AKQualified),
		AKSPKI:    fmt.Sprintf("%x", sha256.Sum256(spki)),
		Policy:    hex.EncodeToString(policy[:]),
	}, nil
}

func parseKey(raw []byte, expected t.Public) (t.Public, *ecdsa.PublicKey, error) {
	pub, err := t.DecodePublic(raw)
	if err == nil && pub.MatchesTemplate(expected) {
		wire, err := pub.Encode()
		key, keyErr := pub.Key()
		if point, ok := key.(*ecdsa.PublicKey); ok && err == nil && keyErr == nil &&
			bytes.Equal(wire, raw) && point.Curve.IsOnCurve(point.X, point.Y) {
			return pub, point, nil
		}
	}
	return t.Public{}, nil, errors.New("unexpected public key template")
}
