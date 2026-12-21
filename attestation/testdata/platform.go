// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	t "github.com/google/go-tpm/legacy/tpm2"
	u "github.com/google/go-tpm/tpmutil"
	"math/big"
	"slices"
)

const akHandle u.Handle = 0x81010071

var selected = t.PCRSelection{Hash: t.AlgSHA256, PCRs: []int{0, 2, 4, 7, 10, 11}}

type Platform struct {
	Witness, AK, Qualified  string
	Firmware                uint64
	PCR0, PCR2, PCR4, PCR11 string
	SecureTail              []string
	IMAPrefix, Executable   string
	IMATail                 []string
}
type evidence struct{ Signature, Quote, Attestation []byte }

func unhex(v string) []byte { b, _ := hex.DecodeString(v); return b }
func extend(base []byte, tail []string) []byte {
	if len(tail) > 32 {
		return nil
	}
	for _, v := range tail {
		if !nonzero(v) {
			return nil
		}
		h := sha256.Sum256(append(base, unhex(v)...))
		base = h[:]
	}
	return base
}

// EFI_VARIABLE_DATA, EFI_GLOBAL_VARIABLE GUID, UTF-16LE name, one-byte enabled value.
func secureStart() []byte {
	b := unhex("61dfe48bca93d211aa0d00e098032b8c")
	b = binary.LittleEndian.AppendUint64(b, 10)
	b = binary.LittleEndian.AppendUint64(b, 1)
	for _, v := range "SecureBoot" {
		b = append(b, byte(v), 0)
	}
	return extend(make([]byte, 32), []string{hash(append(b, 1))})
}
func imaDigest(exe string) string {
	var raw []byte
	for _, f := range [][]byte{append([]byte("sha256:\x00"), unhex(exe)...), []byte("/signer\x00")} {
		raw = binary.LittleEndian.AppendUint32(raw, uint32(len(f)))
		raw = append(raw, f...)
	}
	return hash(raw)
}
func (p Platform) digest() []byte {
	for _, v := range []string{p.PCR0, p.PCR2, p.PCR4, p.PCR11, p.IMAPrefix, p.Executable} {
		if !nonzero(v) {
			return nil
		}
	}
	secure := extend(secureStart(), p.SecureTail)
	ima := extend(extend(unhex(p.IMAPrefix), []string{imaDigest(p.Executable)}), p.IMATail)
	if len(secure) != 32 || len(ima) != 32 {
		return nil
	}
	h := sha256.New()
	for _, v := range [][]byte{unhex(p.PCR0), unhex(p.PCR2), unhex(p.PCR4), secure, ima, unhex(p.PCR11)} {
		h.Write(v)
	}
	return h.Sum(nil)
}
func (c Council) platformsValid() bool {
	if len(c.Platforms) < 4 || len(c.Platforms) > 12 {
		return false
	}
	used := map[string]bool{}
	signers := map[string]bool{}
	for _, p := range c.Platforms {
		if p.Witness == p.AK || used[p.Witness] || used[p.AK] || used[p.Qualified] || parsePoint(p.Witness) == nil || parsePoint(p.AK) == nil || !validHex(p.Qualified, 34) || p.Qualified[:4] != "000b" || len(p.digest()) != 32 {
			return false
		}
		used[p.Witness] = true
		used[p.AK] = true
		used[p.Qualified] = true
		signers[p.Witness] = true
	}
	for _, v := range c.Hardware {
		if !signers[v] {
			return false
		}
	}
	return true
}
func (c Council) platform(key string) (Platform, bool) {
	for _, p := range c.Platforms {
		if p.Witness == key {
			return p, true
		}
	}
	return Platform{}, false
}
func quoteInput(pub string, msg, sig []byte) []byte {
	h := sha256.Sum256(message("quote", []string{pub, hash(msg), hash(sig)}))
	return h[:]
}
func (p Platform) check(msg, raw []byte) bool {
	var a evidence
	if len(raw) > 2048 || !canonical(raw, &a) || !verifyTPM(p.Witness, msg, a.Signature) || !verifyTPM(p.AK, a.Quote, a.Attestation) {
		return false
	}
	ad, e := t.DecodeAttestationData(a.Quote)
	if e != nil || ad.Magic != 0xff544347 || ad.Type != t.TagAttestQuote || ad.ClockInfo.Safe != 1 || ad.FirmwareVersion != p.Firmware || ad.AttestedQuoteInfo == nil || !bytes.Equal(ad.ExtraData, quoteInput(p.Witness, msg, a.Signature)) {
		return false
	}
	b, e := ad.Encode()
	if e != nil || !bytes.Equal(b, a.Quote) {
		return false
	}
	name, e := ad.QualifiedSigner.Encode()
	if e != nil || len(name) != 36 || hex.EncodeToString(name[2:]) != p.Qualified {
		return false
	}
	q := ad.AttestedQuoteInfo
	return q.PCRSelection.Hash == selected.Hash && slices.Equal(q.PCRSelection.PCRs, selected.PCRs) && len(q.PCRDigest) == 32 && bytes.Equal(q.PCRDigest, p.digest())
}
func (c Council) attested(pub string, msg, raw []byte) bool {
	p, ok := c.platform(pub)
	return ok && p.check(msg, raw)
}
func (d *device) bind(c Council) error {
	p, ok := c.platform(d.pub)
	if !ok || !c.platformsValid() {
		return errClosed
	}
	ak, _, qn, e := t.ReadPublic(d.rw, akHandle)
	if e != nil || ak.Attributes != t.FlagSignerDefault|t.FlagNoDA || ak.NameAlg != t.AlgSHA256 || ak.Type != t.AlgECC || ak.ECCParameters == nil || ak.ECCParameters.CurveID != t.CurveNISTP256 || ak.ECCParameters.Sign == nil || ak.ECCParameters.Sign.Alg != t.AlgECDSA || ak.ECCParameters.Sign.Hash != t.AlgSHA256 || hex.EncodeToString(qn) != p.Qualified {
		return errClosed
	}
	k, e := ak.Key()
	pt, ok := k.(*ecdsa.PublicKey)
	if e != nil || !ok || hex.EncodeToString(elliptic.MarshalCompressed(elliptic.P256(), pt.X, pt.Y)) != p.AK {
		return errClosed
	}
	d.platform = p
	// Require a real policy session before opening the write path.
	session, e := d.session()
	if e != nil {
		return errClosed
	}
	defer t.FlushContext(d.rw, session)
	policy, e := t.PolicyGetDigest(d.rw, session)
	if e != nil || !bytes.Equal(policy, d.policy) {
		return errClosed
	}
	return nil
}
func (d *device) session() (u.Handle, error) {
	var salt [32]byte
	if _, e := rand.Read(salt[:]); e != nil {
		return 0, e
	}
	session, _, e := t.StartAuthSession(d.rw, t.HandleNull, t.HandleNull, salt[:], nil, t.SessionPolicy, t.AlgNull, t.AlgSHA256)
	if e != nil {
		return 0, e
	}
	if t.PolicyPCR(d.rw, session, d.platform.digest(), selected) != nil || t.PolicyPassword(d.rw, session) != nil {
		t.FlushContext(d.rw, session)
		return 0, errClosed
	}
	return session, nil
}
func (d *device) sign(msg []byte) ([]byte, error) {
	sig, e := d.signLocal(msg)
	if e != nil {
		return nil, e
	}
	raw, q, e := t.Quote(d.rw, akHandle, string(d.akAuth), "", quoteInput(d.pub, msg, sig), selected, t.AlgNull)
	if e != nil || q.ECC == nil {
		return nil, errClosed
	}
	der, e := asn1.Marshal(struct{ R, S *big.Int }{q.ECC.R, q.ECC.S})
	if e != nil {
		return nil, e
	}
	out, e := json.Marshal(evidence{sig, raw, der})
	if e != nil || !d.platform.check(msg, out) {
		return nil, errClosed
	}
	return out, nil
}
