// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"strconv"
	"time"
)

type KeyChange struct {
	Root, Parent, State, Key string
	Index                    int
	Issued, Expires          int64
}

// Renewing a partially approved transfer must not fork the membership chain.
func (p KeyChange) binding() string {
	p.Issued = 0
	p.Expires = 0
	return digestJSON(p)
}

type Transition struct {
	Plan             KeyChange
	Candidate        []byte
	Approvals, Locks []Vote
	Join             []byte
}
type Migration struct {
	History []Transition
	Next    Transition
	Data    image
}
type rosterState struct {
	Head string
	Keys []string
	Used map[string]bool
}

func application(src image) image {
	out := image{}
	for k, v := range src {
		if k != guard {
			out[k] = v
		}
	}
	return out
}
func (c Council) hardwareValid() bool {
	if len(c.Hardware) != 4 {
		return false
	}
	seen := map[string]bool{}
	for _, p := range c.Hardware {
		if seen[p] || parsePoint(p) == nil {
			return false
		}
		seen[p] = true
	}
	return true
}
func (c Council) authorized(root string, r rosterState, t Transition) bool {
	p := t.Plan
	if p.Root != root || p.Parent != r.Head || !nonzero(p.State) || p.Index < 0 || p.Index >= 4 || parsePoint(p.Key) == nil || r.Used[p.Key] || p.Issued <= 0 || p.Expires <= p.Issued || p.Expires-p.Issued > 600 || len(t.Approvals) < 2 || len(t.Approvals) > 3 {
		return false
	}
	if !verifyTPM(p.Key, message("candidate", p), t.Candidate) {
		return false
	}
	keys := map[string]bool{}
	for _, k := range c.Custodians {
		keys[k] = true
	}
	for _, v := range t.Approvals {
		k, e := hex.DecodeString(v.Key)
		if !keys[v.Key] || e != nil || len(k) != 32 || !ed25519.Verify(k, message("replace", p), v.Signature) {
			return false
		}
		delete(keys, v.Key)
	}
	return true
}
func locked(r rosterState, t Transition) bool {
	if len(t.Locks) != 3 {
		return false
	}
	keys := map[string]bool{}
	for i, k := range r.Keys {
		if i != t.Plan.Index {
			keys[k] = true
		}
	}
	for _, v := range t.Locks {
		if !keys[v.Key] || !verifyTPM(v.Key, message("lock", t.Plan), v.Signature) {
			return false
		}
		delete(keys, v.Key)
	}
	return true
}
func (c Council) history(root string, h []Transition) (rosterState, error) {
	r := rosterState{root, append([]string{}, c.Hardware...), map[string]bool{}}
	if !c.hardwareValid() || len(h) > 64 {
		return r, errClosed
	}
	for _, k := range r.Keys {
		r.Used[k] = true
	}
	for _, v := range h {
		p := v.Plan
		if !c.authorized(root, r, v) || !locked(r, v) || !verifyTPM(p.Key, message("join", p), v.Join) {
			return r, errClosed
		}
		r.Keys[p.Index] = p.Key
		r.Used[p.Key] = true
		r.Head = p.binding()
	}
	return r, nil
}
func (c Council) roster(root string) (rosterState, error) {
	var h []Transition
	b, e := readPrivate(os.Getenv("IL16_ROSTER"), 256<<10)
	if e != nil || !canonical(b, &h) || h == nil {
		return rosterState{}, errClosed
	}
	return c.history(root, h)
}
func (d *device) rotate(role string, c Council, root string, s witnessLedger, head string, b []byte) error {
	var m Migration
	if !canonical(b, &m) || len(m.History) >= 64 {
		return errClosed
	}
	r, e := c.history(root, m.History)
	v := m.Next
	p := v.Plan
	if role == "candidate" {
		if e != nil || head != "" || p.Key != d.pub || p.Root != root || p.Parent != r.Head || r.Used[d.pub] || !nonzero(p.State) || p.Index < 0 || p.Index >= 4 || p.Issued <= 0 || p.Issued > time.Now().Unix() || p.Expires <= time.Now().Unix() || p.Expires-p.Issued > 600 {
			return errClosed
		}
		sig, e := d.sign(message("candidate", p))
		if e != nil {
			return e
		}
		return emitWitness(sig)
	}
	if e != nil || !c.authorized(root, r, v) || m.Data[policyKey] != root || m.Data[guard] != "" || digestJSON(m.Data) != p.State {
		return errClosed
	}
	now := time.Now().Unix()
	next := p.binding()
	if now < p.Issued {
		return errClosed
	}
	if role == "join" {
		if !locked(r, v) || p.Key != d.pub {
			return errClosed
		}
		if head == "" {
			s = witnessLedger{Root: root, Roster: next, Index: p.Index, Data: application(m.Data)}
			s.Data[guard] = strconv.FormatUint(c.Mirrors[p.Index].Cluster, 10)
			if d.save(s, "") != nil {
				return errClosed
			}
		} else if s.Roster != next || s.Index != p.Index || digestJSON(application(s.Data)) != p.State {
			return errClosed
		}
		sig, e := d.sign(message("join", p))
		if e != nil {
			return e
		}
		return emitWitness(sig)
	}
	if head == "" || s.Index < 0 || s.Index >= 4 || s.Index == p.Index || r.Keys[s.Index] != d.pub || digestJSON(application(s.Data)) != p.State {
		return errClosed
	}
	if role == "lock" {
		if s.Roster != r.Head || s.Locked != "" && s.Locked != next {
			return errClosed
		}
		if s.Locked == "" {
			if now >= p.Expires {
				return errClosed
			}
			s.Locked = next
			if d.save(s, head) != nil {
				return errClosed
			}
		}
		sig, e := d.sign(message("lock", p))
		if e != nil {
			return e
		}
		return emitWitness(Vote{d.pub, sig})
	}
	if role != "commit" || !locked(r, v) || !verifyTPM(p.Key, message("join", p), v.Join) {
		return errClosed
	}
	if s.Roster == next && s.Locked == "" {
		return nil
	}
	if s.Roster != r.Head || s.Locked != next {
		return errClosed
	}
	s.Roster = next
	s.Locked = ""
	return d.save(s, head)
}
