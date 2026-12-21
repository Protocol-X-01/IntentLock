// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	protocol = "intentlock-instructions-v1"
	maxText  = 64 << 10
	maxWire  = 6*maxText + 2048
	maxEpoch = 999999999999
)

var (
	namePattern   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
	invalid       = errors.New("invalid signed record")
	stale         = errors.New("checkpoint mismatch, missing history or rollback")
	conflict      = errors.New("checkpoint conflict or uncertain commit, reconcile before retry")
	expired       = errors.New("instruction retention deadline reached")
)

type document struct {
	Protocol string `json:"protocol"`
	Vault    string `json:"vault"`
	Epoch    uint64 `json:"epoch"`
	Previous string `json:"previous"`
	Until    int64  `json:"valid_and_retain_until_unix"`
	Text     string `json:"text"`
}
type signed struct {
	Record    document `json:"record"`
	Signature []byte   `json:"signature"`
}
type checkpoint struct {
	Epoch   uint64 `json:"epoch"`
	Digest  string `json:"sha256"`
	Version string `json:"object_version"`
}

func (c checkpoint) pin() string {
	if c.Epoch == 0 {
		return "genesis"
	}
	return fmt.Sprintf("%d:%s", c.Epoch, c.Digest)
}
func (c checkpoint) valid() bool {
	return c.Epoch > 0 && c.Epoch <= maxEpoch && digestPattern.MatchString(c.Digest) && (validVersion(c.Version) || strings.HasPrefix(c.Version, manifestPrefix) && len(c.Version) <= 8192)
}
func previous(pin string) (uint64, error) {
	if pin == "genesis" {
		return 0, nil
	}
	seq, digest, ok := strings.Cut(pin, ":")
	n, e := strconv.ParseUint(seq, 10, 64)
	if !ok || e != nil || n == 0 || n > maxEpoch || strconv.FormatUint(n, 10) != seq || !digestPattern.MatchString(digest) {
		return 0, stale
	}
	return n, nil
}
func hash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func canonical(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	} // only concrete JSON records without arbitrary values
	return b
}
func decode(b []byte, v any) error {
	if len(b) == 0 || len(b) > maxWire || json.Unmarshal(b, v) != nil || !bytes.Equal(b, canonical(v)) {
		return invalid
	}
	return nil
}
func bounded(r io.Reader, n int) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, int64(n)+1))
	if e != nil || len(b) > n || len(b) == 0 {
		return nil, errors.New("empty, unreadable or oversized input")
	}
	return b, nil
}
func (d document) valid() bool {
	p, e := previous(d.Previous)
	return e == nil && d.Epoch == p+1 && d.Epoch <= maxEpoch && d.Protocol == protocol && namePattern.MatchString(d.Vault) && d.Until > 0 && d.Until <= 253402300799 && len(d.Text) <= maxText && strings.TrimSpace(d.Text) != "" && utf8.ValidString(d.Text) && !strings.ContainsRune(d.Text, 0)
}
func sign(key ed25519.PrivateKey, vault, pin string, until time.Time, text []byte) ([]byte, error) {
	n, e := previous(pin)
	if e != nil {
		return nil, e
	}
	d := document{protocol, vault, n + 1, pin, until.Unix(), string(text)}
	if !d.valid() || len(key) != ed25519.PrivateKeySize {
		return nil, invalid
	}
	return canonical(signed{d, ed25519.Sign(key, canonical(d))}), nil
}
func authenticate(b []byte, vault string, pub ed25519.PublicKey) (document, error) {
	var s signed
	if decode(b, &s) != nil || !s.Record.valid() || s.Record.Vault != vault || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, canonical(s.Record), s.Signature) {
		return document{}, invalid
	}
	return s.Record, nil
}
func publicKey(s string) (ed25519.PublicKey, error) {
	if !digestPattern.MatchString(s) {
		return nil, errors.New("expected pinned Ed25519 public key in hex")
	}
	return hex.DecodeString(s)
}

// A backend is scoped to one vault. Checkpoints are append-only and indexed
// by numeric epoch. A lost write response must never be treated as a success.
type backend interface {
	requiresRetention() bool
	head(context.Context) (checkpoint, error)
	at(context.Context, uint64) (checkpoint, error)
	stage(context.Context, checkpoint, []byte, time.Time) (string, error)
	load(context.Context, checkpoint) ([]byte, time.Time, error)
	appendCheckpoint(context.Context, checkpoint) error
}
type vault struct {
	store backend
	name  string
	pub   ed25519.PublicKey
	now   func() time.Time
}

func (v vault) verified(ctx context.Context, c checkpoint) (document, error) {
	if !c.valid() {
		return document{}, stale
	}
	b, until, e := v.store.load(ctx, c)
	if e != nil {
		return document{}, e
	}
	if hash(b) != c.Digest {
		return document{}, invalid
	}
	d, e := authenticate(b, v.name, v.pub)
	if e != nil || d.Epoch != c.Epoch || (v.store.requiresRetention() || !until.IsZero()) && until.Before(time.Unix(d.Until, 0)) {
		return document{}, invalid
	}
	return d, nil
}

// Only read returns text. head is for reconciliation and never supplies a trust pin automatically.
func (v vault) read(ctx context.Context, pin string, audit bool) (checkpoint, document, error) {
	c, e := v.store.head(ctx)
	if e != nil {
		return checkpoint{}, document{}, e
	}
	if !c.valid() || pin != "" && pin != c.pin() {
		return checkpoint{}, document{}, stale
	}
	d, e := v.verified(ctx, c)
	if e != nil {
		return checkpoint{}, document{}, e
	}
	if audit {
		cur := d
		for cur.Epoch > 1 {
			old, err := v.store.at(ctx, cur.Epoch-1)
			if err != nil || old.pin() != cur.Previous {
				return checkpoint{}, document{}, stale
			}
			cur, err = v.verified(ctx, old)
			if err != nil {
				return checkpoint{}, document{}, err
			}
		}
	}
	final, e := v.store.head(ctx)
	if e != nil || ctx.Err() != nil || final != c {
		return checkpoint{}, document{}, stale
	}
	if pin != "" && v.now().Unix() >= d.Until {
		return checkpoint{}, document{}, expired
	}
	return c, d, nil
}

func (v vault) commit(ctx context.Context, pin string, b []byte) (checkpoint, error) {
	d, e := authenticate(b, v.name, v.pub)
	if e != nil {
		return checkpoint{}, e
	}
	if pin != d.Previous {
		return checkpoint{}, stale
	}
	now := v.now()
	until := time.Unix(d.Until, 0).UTC()
	if !until.After(now) || until.After(now.AddDate(10, 0, 0)) {
		return checkpoint{}, errors.New("retention must be in the future within ten years")
	}
	old, e := v.store.head(ctx)
	if e != nil {
		return checkpoint{}, e
	}
	if old.pin() != pin {
		return checkpoint{}, stale
	}
	if old.Epoch > 0 {
		if _, e = v.verified(ctx, old); e != nil {
			return checkpoint{}, e
		}
	} else if old != (checkpoint{}) {
		return checkpoint{}, stale
	}
	c := checkpoint{Epoch: d.Epoch, Digest: hash(b)}
	c.Version, e = v.store.stage(ctx, c, b, until)
	if e != nil {
		return checkpoint{}, e
	}
	if _, e = v.verified(ctx, c); e != nil {
		return checkpoint{}, e
	}
	latest, e := v.store.head(ctx)
	if e != nil || latest != old || ctx.Err() != nil {
		return checkpoint{}, stale
	}
	if v.now().Unix() >= d.Until {
		return checkpoint{}, expired
	}
	if e = v.store.appendCheckpoint(ctx, c); e != nil {
		return checkpoint{}, conflict
	}
	current, e := v.store.head(ctx)
	if e != nil || current != c || ctx.Err() != nil || v.now().Unix() >= d.Until {
		return checkpoint{}, conflict
	}
	return c, nil
}
