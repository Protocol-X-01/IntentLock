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
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	policyKey = "/il15/meta/policy"
	sealKey   = "/il15/meta/sealed"
	activeKey = "/il15/meta/active"
	guard     = "/il15/cluster"
)

type Node struct {
	Cluster   uint64
	CA        string
	Endpoints []string
}
type Council struct {
	Primary, Spare Node
	Clients        []string
	Mirrors        []Node
	Custodians     []string
}
type Order struct {
	Policy, Nonce, State string
	Issued, Expires      int64
}
type Permit struct {
	Plan  Order
	Votes []Vote
}

func (o Order) token() string { return digestJSON([]string{o.Policy, o.Nonce, o.State}) }
func (c Council) valid() bool {
	if len(c.Clients) != 2 || len(c.Mirrors) != 4 || len(c.Custodians) != 3 {
		return false
	}
	seen := map[string]bool{}
	ids := map[uint64]bool{}
	for _, n := range append([]Node{c.Primary, c.Spare}, c.Mirrors...) {
		if !n.validNode() || ids[n.Cluster] || seen[n.CA] {
			return false
		}
		ids[n.Cluster] = true
		seen[n.CA] = true
		for _, url := range n.Endpoints {
			if seen[url] {
				return false
			}
			seen[url] = true
		}
	}
	for _, k := range append(append([]string{}, c.Clients...), c.Custodians...) {
		if !nonzero(k) || seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}
func council(pin string) (Council, error) {
	var c Council
	b, e := readPrivate(os.Getenv("IL15_POLICY"), 16384)
	if e != nil || !nonzero(pin) || hash(b) != pin || !canonical(b, &c) || !c.valid() {
		return Council{}, errClosed
	}
	return c, nil
}
func (p profile) rootPolicy() (Council, error) {
	c, e := council(p.Root)
	if e != nil || digestJSON(Node{p.Fleet.Cluster, p.Fleet.CA, p.Fleet.Endpoints}) != digestJSON(c.Primary) || len(p.Continuity.Sites) != 2 {
		return Council{}, errClosed
	}
	for _, s := range p.Continuity.Sites {
		for _, n := range append([]Node{c.Primary, c.Spare}, c.Mirrors...) {
			if s.Cluster == n.Cluster || s.CA == n.CA {
				return Council{}, errClosed
			}
		}
		for _, v := range c.Clients {
			if s.Client == v {
				return Council{}, errClosed
			}
		}
	}
	for _, k := range c.Custodians {
		for _, v := range append([]string{p.Fleet.Identity, p.Fleet.Consent, p.Route.User, p.Route.Revoker, p.Public, p.Authority, p.Registry, p.Monitor}, p.Continuity.Witnesses...) {
			if k == v {
				return Council{}, errClosed
			}
		}
	}
	return c, nil
}
func (p profile) client(n uint64) (string, error) {
	c, e := p.rootPolicy()
	if e != nil {
		return "", e
	}
	switch os.Getenv("IL15_EPOCH") {
	case "0":
		return p.Continuity.Sites[n%2].Client, nil
	case "1":
		return c.Clients[n%2], nil
	}
	return "", errClosed
}
func (c Council) permit(path, pin string, live bool) (Order, error) {
	var v Permit
	b, e := readPrivate(path, 8192)
	if e != nil || !canonical(b, &v) || len(v.Votes) < 2 || len(v.Votes) > 3 {
		return Order{}, errClosed
	}
	m := v.Plan
	if m.Policy != pin || !nonzero(m.Nonce) || m.State != "seal" && !nonzero(m.State) || m.Issued <= 0 || m.Expires <= m.Issued || m.Expires-m.Issued > 120 || live && !m.live() {
		return Order{}, errClosed
	}
	keys := map[string]bool{}
	for _, k := range c.Custodians {
		keys[k] = true
	}
	raw, _ := json.Marshal(m)
	for _, vote := range v.Votes {
		key, e := hex.DecodeString(vote.Key)
		if !keys[vote.Key] || e != nil || len(key) != 32 || !ed25519.Verify(key, append([]byte("IntentLock/G15/global/v1\n"), raw...), vote.Signature) {
			return Order{}, errClosed
		}
		delete(keys, vote.Key)
	}
	return m, nil
}
func (m Order) live() bool { return fresh(m.Issued, m.Expires, time.Now().Unix()) }
func (n Node) call(ctx context.Context, dir, body string, choose bool, out *image) bool {
	var q profile
	q.Fleet.Cluster = n.Cluster
	q.Fleet.CA = n.CA
	q.Fleet.Endpoints = n.Endpoints
	ok, e := q.direct(ctx, body, dir, choose, out)
	return ok && e == nil
}
func mirrorDir(i int) string {
	d := os.Getenv("IL15_MIRRORS")
	if !absolute(d) {
		return ""
	}
	return filepath.Join(d, strconv.Itoa(i))
}
func (c Council) quorum(fn func(int, Node) bool) bool {
	ch := make(chan bool, 4)
	for i, n := range c.Mirrors {
		go func() { ch <- fn(i, n) }()
	}
	count := 0
	for range c.Mirrors {
		if <-ch {
			count++
		}
	}
	return count >= 3
}

// Every global operation, including rechecks, requires independent live agreement.
func (p profile) control(ctx context.Context, body string) (bool, error) {
	if p.regional() {
		return p.direct(ctx, body, os.Getenv("IL15_REGION_DIR"), false, nil)
	}
	c, e := p.rootPolicy()
	if e != nil {
		return false, e
	}
	target := c.Primary
	cond := absent(sealKey) + absent(activeKey)
	switch os.Getenv("IL15_EPOCH") {
	case "0":
	case "1":
		m, e := c.permit(os.Getenv("IL15_CERT"), p.Root, false)
		if e != nil || m.State == "seal" {
			return false, errClosed
		}
		target = c.Spare
		cond = exact(sealKey, m.Nonce) + exact(activeKey, m.token())
	default:
		return false, errClosed
	}
	body = exact(policyKey, p.Root) + cond + body
	// Validate the live fence last for reads. Persist witnesses first on writes.
	primary := func() bool { return target.call(ctx, os.Getenv("INTENTLOCK_FLEET_DIR"), body, true, nil) }
	_, op, ok := strings.Cut(body, "\n\n")
	if !ok {
		return false, errClosed
	}
	read := strings.HasPrefix(op, "get ")
	if !read && !strings.HasPrefix(op, "put ") {
		return false, errClosed
	}
	if read && !primary() {
		return false, nil
	}
	if !c.quorum(func(i int, n Node) bool { return n.call(ctx, mirrorDir(i), body, false, nil) }) {
		return false, nil
	}
	return read || primary(), nil
}

type image map[string]string

var slotPattern = regexp.MustCompile("^/il15/slot/[a-f0-9]{64}/[0-9]{1,2}$")
var stopPattern = regexp.MustCompile("^/il15/(identity|consent)/[a-f0-9]{64}$")
var movePattern = regexp.MustCompile("^/il15/transfer/[a-f0-9]{64}/[0-9]{1,7}/(active|frozen)$")

func decodeImage(raw []byte, out *image) bool {
	var v struct {
		Response struct {
			Range struct {
				More  bool
				Count int
				Kvs   []struct {
					Key, Value     []byte
					Version, Lease int64
				}
			} `json:"response_range"`
		}
	}
	if json.Unmarshal(raw, &v) != nil {
		return false
	}
	r := v.Response.Range
	if r.More || r.Count < 1 || r.Count > 4096 || len(r.Kvs) != r.Count {
		return false
	}
	data := image{}
	for _, kv := range r.Kvs {
		k, x := string(kv.Key), string(kv.Value)
		if kv.Version != 1 || kv.Lease != 0 || x == "" || data[k] != "" {
			return false
		}
		switch {
		case k == guard, k == policyKey, k == sealKey, k == activeKey:
		case stopPattern.MatchString(k) && x == "stopped":
		case slotPattern.MatchString(k) && receipt.MatchString(x):
		case movePattern.MatchString(k) && nonzero(x):
		default:
			return false
		}
		data[k] = x
	}
	*out = data
	return true
}

func (n Node) snapshot(ctx context.Context, dir string, m Order) (image, bool) {
	var data image
	cond := exact(policyKey, m.Policy) + exact(sealKey, m.Nonce)
	if !n.call(ctx, dir, txn(cond, "get /il15/ --prefix", guard), false, &data) || data[guard] != strconv.FormatUint(n.Cluster, 10) || data[policyKey] != m.Policy || data[sealKey] != m.Nonce {
		return nil, false
	}
	if token := data[activeKey]; token != "" && (m.State == "seal" || token != m.token()) {
		return nil, false
	}
	for _, k := range []string{guard, policyKey, sealKey, activeKey} {
		delete(data, k)
	}
	return data, true
}
func (c Council) agree(ctx context.Context, m Order) (image, error) {
	type result struct {
		data image
		ok   bool
	}
	ch := make(chan result, 4)
	for i, n := range c.Mirrors {
		go func() { d, ok := n.snapshot(ctx, mirrorDir(i), m); ch <- result{d, ok} }()
	}
	counts := map[string]int{}
	var match image
	for range c.Mirrors {
		r := <-ch
		if r.ok && len(r.data) > 0 {
			h := digestJSON(r.data)
			counts[h]++
			if counts[h] >= 3 {
				match = r.data
			}
		}
	}
	if match == nil || m.State != "seal" && digestJSON(match) != m.State {
		return nil, errClosed
	}
	return match, nil
}
func (n Node) ensure(ctx context.Context, dir, cond, k, v string) bool {
	return n.call(ctx, dir, txn(cond+absent(k), "put "+k+" "+v, k), false, nil) || n.call(ctx, dir, txn(cond+exact(k, v), "get "+k, k), false, nil)
}
func (c Council) recoverGlobal(ctx context.Context, m Order, data image) error {
	dir := os.Getenv("INTENTLOCK_FLEET_DIR")
	base := exact(policyKey, m.Policy)
	if !c.Spare.ensure(ctx, dir, base, sealKey, m.Nonce) {
		return errClosed
	}
	base += exact(sealKey, m.Nonce)
	existing, ok := c.Spare.snapshot(ctx, dir, m)
	if !ok {
		return errClosed
	}
	for k, v := range existing {
		if data[k] != v {
			return errClosed
		}
	}
	for k, v := range data {
		if existing[k] == "" && (!m.live() || !c.Spare.ensure(ctx, dir, base+absent(activeKey), k, v)) {
			return errClosed
		}
	}
	got, ok := c.Spare.snapshot(ctx, dir, m)
	if !ok || digestJSON(got) != m.State || !m.live() {
		return errClosed
	}
	if _, e := c.agree(ctx, m); e != nil || !m.live() {
		return errClosed
	}
	if !c.Spare.ensure(ctx, dir, base, activeKey, m.token()) || !m.live() {
		return errClosed
	}
	if !c.quorum(func(i int, n Node) bool {
		d, ok := n.snapshot(ctx, mirrorDir(i), m)
		return ok && digestJSON(d) == m.State && m.live() && n.ensure(ctx, mirrorDir(i), base, activeKey, m.token())
	}) {
		return errClosed
	}
	return nil
}
func dispatch(ctx context.Context, a []string) error {
	if len(a) == 0 || a[0] != "seal-global" && a[0] != "restore-global" {
		return run(ctx, a)
	}
	if len(a) != 3 {
		return errClosed
	}
	c, e := council(a[1])
	if e != nil {
		return e
	}
	m, e := c.permit(a[2], a[1], true)
	if e != nil {
		return e
	}
	seal := a[0] == "seal-global"
	if seal != (m.State == "seal") {
		return errClosed
	}
	if seal && !c.quorum(func(i int, n Node) bool {
		return n.ensure(ctx, mirrorDir(i), exact(policyKey, m.Policy)+absent(activeKey), sealKey, m.Nonce)
	}) {
		return errClosed
	}
	data, e := c.agree(ctx, m)
	if e != nil || !m.live() {
		return errClosed
	}
	if !seal {
		if e = c.recoverGlobal(ctx, m, data); e != nil {
			return e
		}
	}
	_, e = fmt.Println(digestJSON(data))
	return e
}
