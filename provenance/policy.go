// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"golang.org/x/sys/unix"
)

var errClosed = errors.New("review unavailable: verify policy, pins, scope and local audit storage")
var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}$`)

func hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func validHex(s string, n int) bool {
	if len(s) != 2*n || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

type Policy struct {
	Tenant      string `json:"tenant"`
	Tool        string `json:"tool"`
	Release     string `json:"release"`
	Snapshot    string `json:"snapshot"`
	Description string `json:"description"`
	Store       string `json:"store"`
	Audit       string `json:"audit"`
	Publisher   string `json:"publisher"`
	Reviewer    string `json:"reviewer"`
	Issued      int64  `json:"issued"`
	Expires     int64  `json:"expires"`
	Reuse       bool   `json:"reuse"`
}

func absolute(name string) bool {
	return filepath.IsAbs(name) && filepath.Clean(name) == name && name != "/"
}
func (p Policy) valid(now int64) bool {
	return identifier.MatchString(p.Tenant) && identifier.MatchString(p.Tool) && identifier.MatchString(p.Release) &&
		validHex(p.Snapshot, 32) && validHex(p.Publisher, 32) && validHex(p.Reviewer, 32) && p.Publisher != p.Reviewer &&
		absolute(p.Store) && absolute(p.Audit) && p.Store != p.Audit && p.Issued > 0 && p.Issued <= now && p.Expires > now && p.Expires-p.Issued <= 86400 &&
		len(p.Description) <= 1024 && p.Description != "." && fs.ValidPath(p.Description) && strings.TrimSpace(p.Description) == p.Description && !strings.Contains(p.Description, "\\") &&
		strings.IndexFunc(p.Description, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

// Operator-owned material lives outside all assessed workspaces.
func secureOpen(path string, dir bool) (*os.File, error) {
	if !absolute(path) {
		return nil, errClosed
	}
	flags := uint64(unix.O_CLOEXEC | unix.O_RDONLY | unix.O_NONBLOCK)
	if dir {
		flags |= unix.O_DIRECTORY
	}
	fd, e := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: flags, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if e != nil {
		return nil, errClosed
	}
	var st unix.Stat_t
	typ := uint32(unix.S_IFREG)
	if dir {
		typ = unix.S_IFDIR
	}
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != typ || st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0 || (!dir && st.Nlink != 1) {
		unix.Close(fd)
		return nil, errClosed
	}
	return os.NewFile(uintptr(fd), path), nil
}
func readPrivate(path string, limit int64) ([]byte, error) {
	f, e := secureOpen(path, false)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) > limit {
		return nil, errClosed
	}
	return b, nil
}

type scope struct {
	file, pin string
	policy    Policy
}

func load(file, pin string) (scope, error) {
	var p Policy
	b, e := readPrivate(file, 16384)
	if e != nil || hash(b) != pin || json.Unmarshal(b, &p) != nil {
		return scope{}, errClosed
	}
	canonical, _ := json.Marshal(p)
	if !bytes.Equal(bytes.TrimSuffix(b, []byte("\n")), canonical) || !p.valid(time.Now().Unix()) {
		return scope{}, errClosed
	}
	if _, e = os.Lstat(file + ".stop"); !errors.Is(e, os.ErrNotExist) {
		return scope{}, errClosed
	}
	return scope{file, pin, p}, nil
}
func (s scope) active() bool { other, e := load(s.file, s.pin); return e == nil && other == s }
func (s scope) statement(role, evidence string) []byte {
	if role == "publisher" && evidence == "" {
		return []byte("IntentLock/G4/publisher/v1\n" + s.pin + "\n")
	}
	if role == "reviewer" && validHex(evidence, 32) {
		return []byte("IntentLock/G4/reviewer/description-false-positive/v1\n" + s.pin + "\n" + evidence + "\n")
	}
	return nil
}
func (s scope) verify(role, evidence string) bool {
	msg := s.statement(role, evidence)
	if len(msg) == 0 {
		return false
	}
	pub := s.policy.Publisher
	if role == "reviewer" {
		pub = s.policy.Reviewer
	}
	key, e := hex.DecodeString(pub)
	sig, err := readPrivate(s.file+"."+role+".sig", ed25519.SignatureSize)
	return err == nil && e == nil && len(key) == 32 && ed25519.Verify(key, msg, sig)
}
