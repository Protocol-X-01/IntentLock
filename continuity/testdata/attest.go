// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"slices"
)

func takeLock(d *os.File) bool { return unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB) == nil }

// A witness never backs up a generation or clears a recorded withdrawal.
// Re-issuing with a shorter lifetime or more withdrawals is safe under the same fence.
func attest(dir string, m Move, p profile) error {
	d, e := secureOpen(dir, true)
	if e != nil {
		return errClosed
	}
	defer d.Close()
	if !takeLock(d) {
		return errClosed
	}
	seed, e := readPrivate(filepath.Join(dir, "signing.seed"), 32)
	if e != nil || len(seed) != 32 {
		return errClosed
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	pub := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	if !slices.Contains(p.Continuity.Witnesses, pub) {
		return errClosed
	}
	name := filepath.Join(dir, m.Profile+".floor")
	var old Move
	if _, e = os.Lstat(name); e == nil {
		b, e := readPrivate(name, 16384)
		if e != nil || !canonical(b, &old) || old.Profile != m.Profile || old.Generation > m.Generation || old.Denied&m.Denied != old.Denied {
			return errClosed
		}
		if old.Generation == m.Generation {
			old.Denied = m.Denied
			old.Issued = m.Issued
			old.Expires = m.Expires
			if digestJSON(old) != digestJSON(m) {
				return errClosed
			}
		} else {
			if !m.extends(old) {
				return errClosed
			}
		}
	} else if !os.IsNotExist(e) {
		return errClosed
	}
	b, _ := json.Marshal(m)
	f, e := os.CreateTemp(dir, ".pending-")
	if e != nil {
		return errClosed
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	if f.Close() != nil || e != nil || os.Rename(f.Name(), name) != nil || d.Sync() != nil {
		return errClosed
	}
	check, e := readPrivate(name, 16384)
	if e != nil || !bytes.Equal(b, check) || !m.fresh() {
		return errClosed
	}
	v, _ := json.Marshal(Vote{pub, ed25519.Sign(key, m.message("witness-handoff"))})
	_, e = fmt.Println(string(v))
	return e
}
