// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"golang.org/x/sys/unix"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const alpn = "intentlock-g18"
const guestMode = "hardware"

type packet struct {
	Key                string
	Payload, Signature []byte
}
type duplex struct {
	io.Reader
	io.Writer
}

func (duplex) Close() error                     { return nil }
func (duplex) LocalAddr() net.Addr              { return nil }
func (duplex) RemoteAddr() net.Addr             { return nil }
func (duplex) SetDeadline(time.Time) error      { return nil }
func (duplex) SetReadDeadline(time.Time) error  { return nil }
func (duplex) SetWriteDeadline(time.Time) error { return nil }
func sendFrame(w io.Writer, b []byte) error {
	if len(b) == 0 || len(b) > 2*deviceLimit {
		return errClosed
	}
	v := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	n, e := w.Write(append(v, b...))
	if e != nil || n != len(b)+4 {
		return errClosed
	}
	return nil
}
func readFrame(r io.Reader, max int) ([]byte, error) {
	var header [4]byte
	if _, e := io.ReadFull(r, header[:]); e != nil {
		return nil, e
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || uint64(n) > uint64(max) {
		return nil, errClosed
	}
	out := make([]byte, int(n))
	_, e := io.ReadFull(r, out)
	return out, e
}
func tlsProfile() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{alpn}, SessionTicketsDisabled: true}
}
func binding(c *tls.Conn, nonce []byte, root, key string) ([64]byte, error) {
	st := c.ConnectionState()
	if !st.HandshakeComplete || st.DidResume || st.NegotiatedProtocol != alpn || len(nonce) != 32 {
		return [64]byte{}, errClosed
	}
	v, e := st.ExportKeyingMaterial("EXPORTER-IntentLock-G18", nonce, 64)
	if e != nil {
		return [64]byte{}, e
	}
	raw, _ := json.Marshal([]string{"IntentLock/G18/guest/v1", hex.EncodeToString(v), root, key})
	return sha512.Sum512(raw), nil
}
func callerProof(data [64]byte, payload []byte) []byte {
	return message("caller", []string{hex.EncodeToString(data[:]), hash(payload)})
}
func clientExchange(conn net.Conn, g Guest, root string, key ed25519.PrivateKey, b []byte, verify func(Guest, []byte, [64]byte) bool) ([]byte, error) {
	cfg := tlsProfile()
	// No server PKI. Authenticate the fresh TLS exporter by SNP before writing any protected data.
	cfg.InsecureSkipVerify = true
	c := tls.Client(conn, cfg)
	nonce := make([]byte, 32)
	if _, e := rand.Read(nonce); e != nil || sendFrame(c, nonce) != nil {
		return nil, errClosed
	}
	data, e := binding(c, nonce, root, g.Witness)
	if e != nil {
		return nil, e
	}
	report, e := readFrame(c, 4096)
	if e != nil || !verify(g, report, data) {
		return nil, errClosed
	}
	p := packet{hex.EncodeToString(key.Public().(ed25519.PublicKey)), b, ed25519.Sign(key, callerProof(data, b))}
	raw, _ := json.Marshal(p)
	defer clear(raw)
	if sendFrame(c, raw) != nil {
		return nil, errClosed
	}
	reply, e := readFrame(c, deviceLimit+1)
	if e != nil || reply[0] != 1 {
		return nil, errClosed
	}
	return reply[1:], nil
}
func serverExchange(conn net.Conn, s Shield, root, key string, report func([64]byte) ([]byte, error), invoke func(string, []byte) ([]byte, error)) error {
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return errClosed
	}
	defer clear(priv)
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute), KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	if e != nil {
		return errClosed
	}
	cfg := tlsProfile()
	cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}
	c := tls.Server(conn, cfg)
	nonce, e := readFrame(c, 32)
	if e != nil {
		return e
	}
	data, e := binding(c, nonce, root, key)
	if e != nil {
		return e
	}
	raw, e := report(data)
	if e != nil || sendFrame(c, raw) != nil {
		return errClosed
	}
	b, e := readFrame(c, 2*deviceLimit)
	if e != nil {
		return e
	}
	defer clear(b)
	var p packet
	if !canonical(b, &p) || len(p.Payload) > deviceLimit || !nonzero(p.Key) || !ed25519.Verify(unhex(p.Key), callerProof(data, p.Payload), p.Signature) {
		return errClosed
	}
	defer clear(p.Payload)
	for role, k := range s.Roles {
		if k != p.Key {
			continue
		}
		result, e := invoke(role, p.Payload)
		if e != nil || len(result) > deviceLimit {
			return errClosed
		}
		defer clear(result)
		return sendFrame(c, append([]byte{1}, result...))
	}
	return errClosed
}
func protectedCall(ctx context.Context, c Council, root, pub, slot string, b []byte) ([]byte, error) {
	base := os.Getenv("IL18_MIRRORS")
	if !absolute(base) || len(slot) != 1 || slot[0] < '0' || slot[0] > '3' || len(b) > deviceLimit {
		return nil, errClosed
	}
	s, e := c.shield(os.Getenv("IL18_SHIELD"))
	if e != nil {
		return nil, e
	}
	g, e := s.guest(pub)
	if e != nil {
		return nil, e
	}
	seed, e := readPrivate(filepath.Join(base, "caller.seed"), 32)
	if e != nil || len(seed) != 32 {
		return nil, errClosed
	}
	defer clear(seed)
	k := ed25519.NewKeyFromSeed(seed)
	defer clear(k)
	sub, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(sub, filepath.Join(base, slot))
	cmd.Env = []string{"LANG=C", "PATH=/usr/bin:/bin"}
	cmd.SysProcAttr = &unix.SysProcAttr{Setpgid: true}
	in, e := cmd.StdinPipe()
	if e != nil {
		return nil, e
	}
	defer in.Close()
	out, e := cmd.StdoutPipe()
	if e != nil {
		return nil, e
	}
	defer out.Close()
	if cmd.Start() != nil {
		return nil, errClosed
	}
	stop := context.AfterFunc(sub, func() { in.Close(); out.Close(); unix.Kill(-cmd.Process.Pid, unix.SIGKILL) })
	reply, e := clientExchange(duplex{out, in}, g, root, k, b, verifyHardware)
	in.Close()
	out.Close()
	if e != nil {
		unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
	}
	wait := cmd.Wait()
	stop()
	if wait != nil || e != nil || sub.Err() != nil {
		return nil, errClosed
	}
	return reply, nil
}
func guest(path string) error {
	if unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) != nil || unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != nil {
		return errClosed
	}
	timer := time.AfterFunc(15*time.Second, func() { os.Exit(1) })
	defer timer.Stop()
	b, e := readPrivate("/keys/policy", 16384)
	var c Council
	if e != nil || !canonical(b, &c) || !c.valid() || !c.hardwareValid() || !c.platformsValid() {
		return errClosed
	}
	s, e := c.shield("/keys/shield")
	if e != nil {
		return e
	}
	var d device
	e = d.open(path, guestMode)
	d.close()
	if e != nil {
		return e
	}
	if _, e = s.guest(d.pub); e != nil {
		return e
	}
	return serverExchange(duplex{os.Stdin, os.Stdout}, s, hash(b), d.pub, hardwareReport, func(role string, payload []byte) ([]byte, error) {
		cmd := exec.Command("/signer", "witness", path, guestMode, role)
		cmd.Env = []string{"GOMAXPROCS=2"}
		cmd.Stdin = bytes.NewReader(payload)
		var out bounded
		cmd.Stdout = &out
		if cmd.Run() != nil {
			return nil, errClosed
		}
		return out.buf.Bytes(), nil
	})
}
func maintenance(slot, pub string) error {
	root := os.Getenv("IL18_PIN")
	c, e := council(root)
	if e != nil {
		return errClosed
	}
	b, e := io.ReadAll(io.LimitReader(os.Stdin, deviceLimit+1))
	if e != nil {
		return errClosed
	}
	reply, e := protectedCall(context.Background(), c, root, pub, slot, b)
	if e != nil {
		return e
	}
	_, e = os.Stdout.Write(reply)
	return e
}
