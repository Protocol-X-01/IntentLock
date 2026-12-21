// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"slices"
	"strings"
)

type challenge struct {
	Policy, Tip, Action, Nonce string
	Parent                     string
	Site                       int
	Issued, Expires            int64
}
type vote struct {
	Key       string
	Signature []byte
}
type evidence struct{ Custodians, Witnesses []vote }
type request struct {
	Challenge  challenge
	Custodians []vote
}

func (p drPolicy) ask(tip, action string, site int, now int64) challenge {
	var n [32]byte
	rand.Read(n[:])
	return challenge{hash(canonical(p)), tip, action, hex.EncodeToString(n[:]), "", site, now, now + 120}
}
func (q challenge) valid(p drPolicy, now int64) bool {
	n, e := previous(q.Tip)
	return (q.Action == "confirm" && digestPattern.MatchString(q.Parent) || q.Action != "confirm" && q.Parent == "") && q.Policy == hash(canonical(p)) && e == nil && n >= 1 && n <= maxHistory && (q.Action == "restore" || q.Action == "audit" || q.Action == "confirm") && q.Site >= 0 && q.Site < len(p.Sites) && digestPattern.MatchString(q.Nonce) && q.Nonce != strings.Repeat("0", 64) && q.Issued > 0 && q.Issued <= now && q.Expires > now && q.Expires-q.Issued <= 120
}
func (q challenge) message(role string) []byte {
	return append([]byte("IntentLock/G13/"+role+"/v1\n"), canonical(q)...)
}
func (q challenge) cast(k ed25519.PrivateKey, role string) vote {
	return vote{hex.EncodeToString(k.Public().(ed25519.PublicKey)), ed25519.Sign(k, q.message(role))}
}
func (q challenge) quorum(votes []vote, keys []string, role string, threshold int) bool {
	if len(votes) < threshold || len(votes) > len(keys) {
		return false
	}
	used := map[string]bool{}
	for _, v := range votes {
		k, e := publicKey(v.Key)
		if e != nil || used[v.Key] || !slices.Contains(keys, v.Key) || !ed25519.Verify(k, q.message(role), v.Signature) {
			return false
		}
		used[v.Key] = true
	}
	return true
}
func (q challenge) approved(p drPolicy, ev evidence, now int64) bool {
	return q.valid(p, now) && q.quorum(ev.Custodians, p.Custodians, "custodian", 2) && q.quorum(ev.Witnesses, p.Witnesses, "witness", 3)
}

// Each independently administered witness keeps its key and write-once history together.
// Re-enrollment is never performed by the voting path.
func anchorName(i int) string { return fmt.Sprintf("%012d.anchor", i) }
func advance(d *os.File, policy string, h history) error {
	fd := int(d.Fd())
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return conflict
	}
	defer unix.Flock(fd, unix.LOCK_UN)
	b, e := readFile(d, "policy", 64)
	if e != nil || string(b) != policy {
		return invalid
	}
	copyfd, e := unix.Openat(fd, ".", unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if e != nil {
		return invalid
	}
	f := os.NewFile(uintptr(copyfd), "state")
	names, e := f.Readdirnames(maxHistory + 3)
	f.Close()
	if e != nil && e != io.EOF || len(names) < 2 || len(names)-2 >= len(h.pins) {
		return stale
	}
	slices.Sort(names)
	for i, name := range names[:len(names)-2] {
		if name != anchorName(i+1) {
			return stale
		}
		a, e := readFile(d, name, 100)
		if e != nil || string(a) != h.pins[i+1] {
			return stale
		}
	}
	if names[len(names)-2] != "policy" || names[len(names)-1] != "signing.seed" {
		return invalid
	}
	for i := len(names) - 1; i < len(h.pins); i++ {
		if e = createOnce(d, anchorName(i), []byte(h.pins[i]), false); e != nil {
			return e
		}
	}
	return d.Sync()
}
