// Copyright 2026 Protocol-X. Confidential guest only.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"golang.org/x/sys/unix"
)

const keyMount = "/keys"

func guestSecrets() bool {
	var st unix.Statfs_t
	if unix.Statfs(keyMount, &st) != nil || st.Type != unix.TMPFS_MAGIC || st.Flags&unix.ST_RDONLY == 0 {
		return false
	}
	dir, e := secureOpen(keyMount, true)
	if e != nil {
		return false
	}
	dir.Close()
	return true
}
func ledgerCipher(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 || bytes.Equal(key, make([]byte, 32)) {
		return nil, errClosed
	}
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCMWithRandomNonce(b)
}
func (d *device) sealRecord(plain []byte) ([]byte, error) {
	a, e := ledgerCipher(d.storage)
	if e != nil {
		return nil, e
	}
	return a.Seal(nil, nil, plain, []byte("IntentLock/G18/record/v1\n"+d.pub)), nil
}
func (d *device) readRecord(path string) ([]byte, []byte, error) {
	raw, e := readPrivate(path, deviceLimit+28)
	if e != nil {
		return nil, nil, e
	}
	a, e := ledgerCipher(d.storage)
	if e != nil {
		return nil, nil, e
	}
	plain, e := a.Open(nil, nil, raw, []byte("IntentLock/G18/record/v1\n"+d.pub))
	return plain, raw, e
}
