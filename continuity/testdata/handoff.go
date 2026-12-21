// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

type Region struct {
	Cluster    uint64
	CA, Client string
	Endpoints  []string
}
type Configuration struct {
	Sites     []Region
	Witnesses []string
}
type Move struct {
	Profile, Parent, Nonce, Enrollment, Confirmation, Approval string
	Generation                                                 uint64
	Slots                                                      []string
	Denied                                                     uint8 // bit 0 identity, bit 1 consent
	Issued, Expires                                            int64
}
type Vote struct {
	Key       string
	Signature []byte
}
type Certificate struct {
	Plan              Move
	Identity, Consent []byte
	Votes             []Vote
}

func (p profile) configValid() bool {
	c := p.Continuity
	if len(c.Sites) != 2 || len(c.Witnesses) != 4 || !p.fleetValid() {
		return false
	}
	seen := map[string]bool{}
	for _, v := range []string{p.Authority, p.Registry, p.Public, p.Monitor, p.Route.User, p.Route.Revoker, p.Route.Steps[0].Verifier, p.Fleet.Identity, p.Fleet.Consent, p.Fleet.CA} {
		seen[v] = true
	}
	clusters := map[uint64]bool{p.Fleet.Cluster: true}
	for _, v := range c.Sites {
		if clusters[v.Cluster] || seen[v.CA] || seen[v.Client] || !nonzero(v.Client) || v.Client == v.CA {
			return false
		}
		q := p
		q.Fleet.Cluster = v.Cluster
		q.Fleet.CA = v.CA
		q.Fleet.Endpoints = v.Endpoints
		if !q.fleetValid() {
			return false
		}
		clusters[v.Cluster] = true
		seen[v.Client] = true
		seen[v.CA] = true
	}
	for _, v := range c.Witnesses {
		if !nonzero(v) || seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}
func (p profile) regional() bool {
	for _, site := range p.Continuity.Sites {
		if p.Fleet.Cluster == site.Cluster {
			return true
		}
	}
	return false
}
func (p profile) region(n uint64) profile {
	s := p.Continuity.Sites[n%2]
	p.Fleet.CA = s.CA
	p.Fleet.Cluster = s.Cluster
	p.Fleet.Endpoints = s.Endpoints
	return p
}
func generation() (uint64, error) {
	s := os.Getenv("IL14_GENERATION")
	n, e := strconv.ParseUint(s, 10, 32)
	if e != nil || n > 1000000 || strconv.FormatUint(n, 10) != s {
		return 0, errClosed
	}
	return n, nil
}
func (p profile) marker(n uint64, kind string) string {
	return fmt.Sprintf("/il14/transfer/%s/%d/%s", digestJSON([]string{p.Tenant, p.Stream}), n, kind)
}
func (p profile) active(n uint64, token string) string {
	if n == 0 {
		return absent(p.marker(0, "active"))
	}
	return exact(p.marker(n, "active"), token)
}
func (p profile) certificate(n uint64) (Certificate, error) {
	var c Certificate
	if n == 0 {
		return c, nil
	}
	b, e := readPrivate(filepath.Join(p.Route.Status, fmt.Sprintf("%s.epoch-%d", digestJSON(p), n)), 16384)
	if e != nil || !canonical(b, &c) || c.Plan.Generation != n || !c.valid(p, true) {
		return Certificate{}, errClosed
	}
	return c, nil
}
func (c Certificate) token() string {
	if c.Plan.Generation == 0 {
		return "genesis"
	}
	return digestJSON(c.Plan)
}
func (p profile) leader() (string, profile, error) {
	n, e := generation()
	if e != nil || !p.configValid() {
		return "", profile{}, errClosed
	}
	raw, e := readPrivate(filepath.Join(os.Getenv("INTENTLOCK_FLEET_DIR"), "cert.pem"), 65536)
	if e != nil || hash(raw) != p.Continuity.Sites[n%2].Client {
		return "", profile{}, errClosed
	}
	c, e := p.certificate(n)
	if e != nil || c.Plan.Denied != 0 || n > 0 && !c.Plan.proofs(p) {
		return "", profile{}, errClosed
	}
	return p.active(n, c.token()) + absent(p.marker(n, "frozen")) + absent(p.marker(n+1, "active")), p.region(n), nil
}
func (p profile) install(ctx context.Context, k, v string) bool {
	ok, e := p.control(ctx, txn(absent(k), "put "+k+" "+v, k))
	return e == nil && (ok || p.matches(ctx, exact(k, v), k))
}
func (m Move) message(role string) []byte {
	b, _ := json.Marshal(m)
	return append([]byte("IntentLock/G14/"+role+"/v1\n"), b...)
}
func (m Move) verify(role, key string, sig []byte) bool {
	k, e := hex.DecodeString(key)
	return e == nil && len(k) == 32 && ed25519.Verify(k, m.message(role), sig)
}
func (c Certificate) valid(p profile, full bool) bool {
	m := c.Plan
	if m.Profile != digestJSON(p) || m.Generation == 0 || m.Generation > 1000000 || m.Denied > 3 || m.Issued <= 0 || m.Expires <= m.Issued || m.Expires-m.Issued > 120 || len(m.Slots) < 2 || len(m.Slots) > len(p.Route.Steps)+2 {
		return false
	}
	for _, s := range []string{m.Nonce, m.Enrollment, m.Confirmation, m.Approval} {
		if !nonzero(s) {
			return false
		}
	}
	if m.Generation == 1 && m.Parent != "genesis" || m.Generation > 1 && !nonzero(m.Parent) {
		return false
	}
	for i, r := range m.Slots {
		if !receipt.MatchString(r) || r != fmt.Sprintf("%d:%s", i+1, r[len(r)-64:]) {
			return false
		}
	}
	if !m.verify("identity-handoff", p.Fleet.Identity, c.Identity) || !m.verify("consent-handoff", p.Fleet.Consent, c.Consent) {
		return false
	}
	if !full {
		return len(c.Votes) == 0
	}
	if len(c.Votes) < 3 || len(c.Votes) > 4 {
		return false
	}
	keys := map[string]bool{}
	for _, k := range p.Continuity.Witnesses {
		keys[k] = true
	}
	for _, v := range c.Votes {
		if !keys[v.Key] || !m.verify("witness-handoff", v.Key, v.Signature) {
			return false
		}
		delete(keys, v.Key)
	}
	return true
}
func (m Move) fresh() bool { return fresh(m.Issued, m.Expires, time.Now().Unix()) }
func (m Move) contents(p profile) string {
	cond := absent(p.slot(uint64(len(m.Slots))))
	for i, v := range m.Slots {
		cond += exact(p.slot(uint64(i)), v)
	}
	for i, k := range []string{p.identityKey(), consentKey(m.Profile)} {
		if m.Denied&(1<<i) != 0 {
			cond += exact(k, "stopped")
		} else {
			cond += absent(k)
		}
	}
	return cond
}
func (m Move) fenced(p profile) string {
	n := m.Generation
	return p.active(n-1, m.Parent) + exact(p.marker(n-1, "frozen"), m.Nonce) + m.contents(p)
}
func (m Move) proofs(p profile) bool {
	stem := filepath.Join(p.Route.Status, m.Profile)
	var a Enrollment
	var b Confirmation
	var u Approval
	x, e := signedFile(stem+".identity", p.Fleet.Identity, "identity", &a)
	y, f := signedFile(stem+".confirmation", p.Fleet.Consent, "confirmation", &b)
	z, g := signedFile(stem+".approval", p.Route.User, "approval", &u)
	now := time.Now().Unix()
	return e == nil && f == nil && g == nil && hash(x) == m.Enrollment && hash(y) == m.Confirmation && hash(z) == m.Approval && a.Tenant == p.Tenant && a.Principal == p.Scope.Principal && a.User == p.Route.User && a.Issued > 0 && a.Issued <= b.Issued && b.Issued <= m.Issued && a.Expires > now && b.Expires > now && a.Expires-a.Issued <= 86400 && b.Expires-b.Issued <= 86400 && b.Profile == m.Profile && b.Identity == m.Enrollment && b.Approval == m.Approval && u.Approved && u.Profile == m.Profile && u.Tenant == p.Tenant && u.Principal == p.Scope.Principal && u.Task == p.Scope.Task && u.Source == p.Route.Source && digestJSON(u.Steps) == digestJSON(p.Route.Steps) && u.Issued > 0 && u.Issued <= m.Issued && u.Expires > now && u.Expires-u.Issued <= 86400
}
func (m Move) stage(ctx context.Context, p profile) bool {
	r := p.region(m.Generation)
	for i, v := range m.Slots {
		if !r.install(ctx, p.slot(uint64(i)), v) {
			return false
		}
	}
	for i, k := range []string{p.identityKey(), consentKey(m.Profile)} {
		if m.Denied&(1<<i) != 0 && !r.install(ctx, k, "stopped") {
			return false
		}
	}
	// A new generation is never selected merely by staging its data.
	return r.matches(ctx, m.contents(p), p.slot(0))
}
func (m Move) prepared(p profile) string { return p.marker(m.Generation, "ready/"+digestJSON(m)) }

// Revalidate the witnessed receipt prefix on both quorums on every release.
func (p profile) releaseState(index uint64) (string, string, bool) {
	n, e := generation()
	if e != nil {
		return "", "", false
	}
	if n == 0 {
		return "", "", true
	}
	c, e := p.certificate(n)
	if e != nil || c.Plan.Denied != 0 || uint64(len(c.Plan.Slots)) > index+1 {
		return "", "", false
	}
	prefix := ""
	for i, r := range c.Plan.Slots {
		prefix += exact(p.slot(uint64(i)), r)
	}
	return prefix, exact(c.Plan.prepared(p), "ready"), true
}
func transfer(ctx context.Context, args []string) error {
	if len(args) < 4 {
		return errClosed
	}
	raw, e := readPrivate(args[1], 16384)
	var p profile
	if e != nil || hash(raw) != args[2] || !canonical(raw, &p) || !p.valid() {
		return errClosed
	}
	if args[0] == "freeze" {
		n, e := generation()
		if e != nil || !nonzero(args[3]) || len(args) != 4 {
			return errClosed
		}
		prev, e := p.certificate(n)
		if e != nil {
			return errClosed
		}
		k := p.marker(n, "frozen")
		cond := p.active(n, prev.token()) + absent(p.marker(n+1, "active"))
		ok, e := p.control(ctx, txn(cond+absent(k), "put "+k+" "+args[3], k))
		if e != nil || !ok && !p.matches(ctx, cond+exact(k, args[3]), k) {
			return errClosed
		}
		return nil
	}
	var c Certificate
	data, e := readPrivate(args[3], 16384)
	if e != nil || !canonical(data, &c) || !c.valid(p, args[0] == "activate") {
		return errClosed
	}
	m := c.Plan
	n := m.Generation
	prev, e := p.certificate(n - 1)
	if e != nil || prev.token() != m.Parent || !m.extends(prev.Plan) || !m.fresh() || !m.proofs(p) {
		return errClosed
	}
	active := p.marker(n, "active")
	base := m.fenced(p) + absent(p.marker(n, "frozen")) + absent(p.marker(n+1, "active"))
	if args[0] == "attest" && len(args) == 5 {
		if !p.matches(ctx, base+absent(active), active) {
			return errClosed
		}
		return attest(args[4], m, p)
	}
	requested, err := generation()
	if err != nil || requested != n {
		return errClosed
	}
	if len(args) != 4 || args[0] != "activate" {
		return errClosed
	}
	installed, e := p.certificate(n)
	if e != nil || installed.token() != c.token() {
		return errClosed
	}
	// The restored site's entire signed chain must terminate at the reserved receipt.
	exe, e := os.Executable()
	if e != nil {
		return errClosed
	}
	d, e := secureOpen(p.Outbox, true)
	if e != nil {
		return errClosed
	}
	defer d.Close()
	if !takeLock(d) {
		return errClosed
	}
	tip := m.Slots[len(m.Slots)-1]
	j := Journal{p, hash([]byte("IntentLock/G14/v1/" + m.Profile)), tip, filepath.Join(filepath.Dir(exe), "intentlock-vault"), d}
	state, e := j.load(ctx)
	if e != nil || state.Stopped || state.Count != uint64(len(m.Slots)-1) || state.Approval != m.Approval {
		return errClosed
	}
	if !p.matches(ctx, base+absent(active), active) && !p.matches(ctx, base+exact(active, c.token()), active) {
		return errClosed
	}
	if !p.matches(ctx, base, active) || !m.stage(ctx, p) || !p.region(n).install(ctx, m.prepared(p), "ready") || !m.proofs(p) || !m.fresh() {
		return errClosed
	}
	ok, e := p.control(ctx, txn(base+absent(active), "put "+active+" "+c.token(), active))
	if e != nil || !ok && !p.matches(ctx, base+exact(active, c.token()), active) {
		return errClosed
	}
	return nil
}
func (m Move) extends(prev Move) bool {
	if prev.Generation == 0 {
		return m.Generation == 1
	}
	if m.Generation != prev.Generation+1 || m.Denied&prev.Denied != prev.Denied || prev.Profile != m.Profile || prev.Approval != m.Approval || len(m.Slots) < len(prev.Slots) {
		return false
	}
	for i, s := range prev.Slots {
		if s != m.Slots[i] {
			return false
		}
	}
	return true
}
