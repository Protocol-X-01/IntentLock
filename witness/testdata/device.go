// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"os"
	"path/filepath"

	t "github.com/google/go-tpm/legacy/tpm2"
	u "github.com/google/go-tpm/tpmutil"
	"golang.org/x/sys/unix"
)

const signHandle u.Handle = 0x81010070
const logIndex u.Handle = 0x01500070
const nvFlags = t.AttrAuthRead | t.AttrAuthWrite | t.AttrNoDA | 0x40
const deviceLimit = 1 << 20

type device struct {
	rw   io.ReadWriteCloser
	dir  *os.File
	auth []byte
	pub  string
}

func (d *device) close() {
	if d.rw != nil {
		d.rw.Close()
	}
	if d.dir != nil {
		d.dir.Close()
	}
	clear(d.auth)
}
func (d *device) open(path, mode string) error {
	var e error
	d.dir, e = secureOpen(path, true)
	if e != nil {
		return errClosed
	}
	if unix.Flock(int(d.dir.Fd()), unix.LOCK_EX) != nil {
		return errClosed
	}
	d.auth, e = readPrivate(filepath.Join(path, "auth"), 64)
	if e != nil || len(d.auth) != 64 || bytes.Equal(d.auth[:32], d.auth[32:]) || bytes.Equal(d.auth[:32], make([]byte, 32)) || bytes.Equal(d.auth[32:], make([]byte, 32)) {
		return errClosed
	}
	name := "/dev/tpmrm0"
	if mode == "sim" {
		name = filepath.Join(path, "sim")
	} else if mode != "hardware" {
		return errClosed
	} else if fi, e := os.Lstat(name); e != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return errClosed
	}
	d.rw, e = t.OpenTPM(name)
	if e != nil {
		return errClosed
	}
	p, _, _, e := t.ReadPublic(d.rw, signHandle)
	if e != nil || p.Type != t.AlgECC || p.NameAlg != t.AlgSHA256 || p.Attributes != t.FlagSignerDefault&^t.FlagRestricted|t.FlagNoDA || p.ECCParameters == nil || p.ECCParameters.CurveID != t.CurveNISTP256 || p.ECCParameters.Sign == nil || p.ECCParameters.Sign.Alg != t.AlgECDSA || p.ECCParameters.Sign.Hash != t.AlgSHA256 {
		return errClosed
	}
	key, e := p.Key()
	if e != nil {
		return errClosed
	}
	k, ok := key.(*ecdsa.PublicKey)
	if !ok || !elliptic.P256().IsOnCurve(k.X, k.Y) {
		return errClosed
	}
	d.pub = hex.EncodeToString(elliptic.MarshalCompressed(elliptic.P256(), k.X, k.Y))
	return nil
}
func (d *device) head() (string, error) {
	p, e := t.NVReadPublic(d.rw, logIndex)
	if e != nil || p.NVIndex != logIndex || p.Attributes&^t.AttrWritten != nvFlags || p.NameAlg != t.AlgSHA256 || p.DataSize != 32 || len(p.AuthPolicy) != 0 {
		return "", errClosed
	}
	if p.Attributes&t.AttrWritten == 0 {
		return "", nil
	}
	b, e := t.NVReadEx(d.rw, logIndex, logIndex, string(d.auth[32:]), 32)
	if e != nil || len(b) != 32 {
		return "", errClosed
	}
	return hex.EncodeToString(b), nil
}

type witnessLedger struct {
	Prev, Root, Roster, Locked string
	Index                      int
	Data                       image
}

func address(prev string, raw []byte) string {
	h, _ := hex.DecodeString(prev)
	if prev == "" {
		h = make([]byte, 32)
	}
	digest := sha256.Sum256(raw)
	return hash(append(h, digest[:]...))
}
func (d *device) load() (witnessLedger, string, error) {
	var s witnessLedger
	head, e := d.head()
	if e != nil || head == "" {
		return s, head, e
	}
	b, e := readPrivate(filepath.Join(d.dir.Name(), head), deviceLimit)
	if e != nil || !canonical(b, &s) || s.Prev != "" && !nonzero(s.Prev) || address(s.Prev, b) != head || s.Data == nil {
		return witnessLedger{}, "", errClosed
	}
	return s, head, nil
}
func (d *device) save(s witnessLedger, prev string) error {
	s.Prev = prev
	b, e := json.Marshal(s)
	if e != nil || len(b) > deviceLimit || len(s.Data) > 4096 {
		return errClosed
	}
	next := address(prev, b)
	path := filepath.Join(d.dir.Name(), next)
	f, e := os.CreateTemp(d.dir.Name(), ".pending-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	if f.Close() != nil || e != nil {
		return errClosed
	}
	if e = unix.Renameat2(unix.AT_FDCWD, f.Name(), unix.AT_FDCWD, path, unix.RENAME_NOREPLACE); e != nil && e != unix.EEXIST {
		return errClosed
	}
	if d.dir.Sync() != nil {
		return errClosed
	}
	raw, e := readPrivate(path, deviceLimit)
	if e != nil || !bytes.Equal(raw, b) {
		return errClosed
	}
	if current, e := d.head(); e != nil || current != prev {
		return errClosed
	}
	// TPM2_NV_Extend with a single password session and SHA-256 extend index.
	auth, e := u.Pack(t.HandlePasswordSession, u.U16Bytes(nil), byte(t.AttrContinueSession), u.U16Bytes(d.auth[32:]))
	if e != nil {
		return errClosed
	}
	dig := sha256.Sum256(b)
	_, rc, e := u.RunCommand(d.rw, t.TagSessions, 0x136, logIndex, logIndex, uint32(len(auth)), u.RawBytes(auth), u.U16Bytes(dig[:]))
	if e != nil || rc != u.RCSuccess {
		return errClosed
	}
	_, head, e := d.load()
	if e != nil || head != next {
		return errClosed
	}
	return nil
}
func (d *device) sign(msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	s, e := t.Sign(d.rw, signHandle, string(d.auth[:32]), h[:], nil, &t.SigScheme{Alg: t.AlgECDSA, Hash: t.AlgSHA256})
	if e != nil || s.ECC == nil {
		return nil, errClosed
	}
	sig, e := asn1.Marshal(struct{ R, S *big.Int }{s.ECC.R, s.ECC.S})
	if e != nil || !verifyTPM(d.pub, msg, sig) {
		return nil, errClosed
	}
	return sig, nil
}
func parsePoint(pub string) *ecdsa.PublicKey {
	if !validHex(pub, 33) {
		return nil
	}
	b, _ := hex.DecodeString(pub)
	x, y := elliptic.UnmarshalCompressed(elliptic.P256(), b)
	if x == nil {
		return nil
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
}
func verifyTPM(pub string, msg, sig []byte) bool {
	p := parsePoint(pub)
	h := sha256.Sum256(msg)
	return p != nil && ecdsa.VerifyASN1(p, h[:], sig)
}
