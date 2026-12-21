// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Only this fixed CLI is trusted. Certificate paths are local to the host, never agent input.
const etcdPin = "d32c86658123a1e32b15fc110b31d1a362b8f990dad11458c99491ae40cb50f0"

type Fleet struct {
	Cluster               uint64
	CA, Identity, Consent string
	Endpoints             []string
}
type Enrollment struct {
	Tenant, Principal, User string
	Issued, Expires         int64
}
type Confirmation struct {
	Identity, Profile, Approval string
	Issued, Expires             int64
}

func (p profile) fleetValid() bool {
	f := p.Fleet
	if f.Cluster == 0 || !nonzero(f.CA) || !nonzero(f.Identity) || !nonzero(f.Consent) || f.Identity == f.Consent || len(p.Route.Steps) == 0 || len(f.Endpoints) != 3 && len(f.Endpoints) != 5 {
		return false
	}
	for _, k := range []string{p.Public, p.Monitor, p.Registry, p.Authority, p.Route.Steps[0].Verifier, p.Route.User, p.Route.Revoker} {
		if k == f.Identity || k == f.Consent {
			return false
		}
	}
	seen := map[string]bool{}
	for _, s := range f.Endpoints {
		u, e := url.Parse(s)
		if e != nil || u.Scheme != "https" || s != "https://"+u.Host || u.User != nil || seen[s] || len(s) > 300 {
			return false
		}
		host, port, e := net.SplitHostPort(u.Host)
		n, err := strconv.Atoi(port)
		if e != nil || err != nil || n < 1 || n > 65535 || port != strconv.Itoa(n) || !domain.MatchString(host) && net.ParseIP(host) == nil || strings.ContainsAny(s, ", \t\n") {
			return false
		}
		seen[s] = true
	}
	return true
}
func (p profile) control(ctx context.Context, body string) (bool, error) {
	exe, e := os.Executable()
	if e != nil {
		return false, errClosed
	}
	cli := filepath.Join(filepath.Dir(exe), "etcdctl")
	b, e := os.ReadFile(cli)
	if e != nil || hash(b) != etcdPin {
		return false, errClosed
	}
	dir := os.Getenv("INTENTLOCK_FLEET_DIR")
	d, e := secureOpen(dir, true)
	if e != nil {
		return false, errClosed
	}
	defer d.Close()
	ca, cert, key := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	data, e := readPrivate(ca, 65536)
	if e != nil || hash(data) != p.Fleet.CA {
		return false, errClosed
	}
	for _, f := range []string{cert, key} {
		fd, e := secureOpen(f, false)
		if e != nil {
			return false, errClosed
		}
		fd.Close()
	}
	endpoints := strings.Join(p.Fleet.Endpoints, ",")
	if chosen := os.Getenv("INTENTLOCK_FLEET_ENDPOINT"); chosen != "" {
		ok := false
		for _, s := range p.Fleet.Endpoints {
			ok = ok || s == chosen
		}
		if !ok {
			return false, errClosed
		}
		endpoints = chosen
	}
	deadline, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(deadline, cli, "--endpoints="+endpoints, "--cacert="+ca, "--cert="+cert, "--key="+key, "--dial-timeout=1s", "--command-timeout=2s", "-w", "json", "txn")
	cmd.Env = []string{"GOMAXPROCS=2", "LANG=C"}
	cmd.Stdin = strings.NewReader(exact("/il12/cluster", strconv.FormatUint(p.Fleet.Cluster, 10)) + body)
	var out bounded
	cmd.Stdout = &out
	cmd.WaitDelay = 200 * time.Millisecond
	if cmd.Run() != nil || deadline.Err() != nil {
		return false, errClosed
	}
	var r struct {
		Header struct {
			Cluster  uint64 `json:"cluster_id"`
			Revision int64
		}
		Succeeded bool
		Responses []json.RawMessage
	}
	if json.Unmarshal(bytes.TrimSpace(out.buf.Bytes()), &r) != nil || r.Header.Cluster != p.Fleet.Cluster || r.Header.Revision < 1 || len(r.Responses) != 1 {
		return false, errClosed
	}
	return r.Succeeded, nil
}
func (p profile) slot(index uint64) string {
	return fmt.Sprintf("/il12/slot/%s/%d", digestJSON([]string{p.Tenant, p.Stream}), index)
}
func (p profile) identityKey() string {
	return "/il12/identity/" + digestJSON([]string{p.Tenant, p.Scope.Principal, p.Route.User})
}
func consentKey(pin string) string    { return "/il12/consent/" + pin }
func absent(k string) string          { return fmt.Sprintf("version(%q) = \"0\"\n", k) }
func exact(k, v string) string        { return fmt.Sprintf("version(%q) = \"1\"\nvalue(%q) = %q\n", k, k, v) }
func txn(cond, op, key string) string { return cond + "\n" + op + "\n\nget " + key + "\n\n" }
func (p profile) matches(ctx context.Context, conditions, k string) bool {
	ok, e := p.control(ctx, txn(conditions, "get "+k, k))
	return e == nil && ok
}

// Unique per-stream slot, reserved after fsync of the signed outbox but before committing the vault.
// A lost response can only be reconciled with the identical proposal.
func (j *Journal) reserve(ctx context.Context, index uint64, next string, recovery bool) bool {
	k := j.slot(index)
	prev := ""
	if index == 0 {
		if j.prev != "genesis" {
			return false
		}
	} else {
		if !receipt.MatchString(j.prev) {
			return false
		}
		prev = exact(j.slot(index-1), j.prev)
	}
	if !receipt.MatchString(next) {
		return false
	}
	ok, e := j.control(ctx, txn(prev+absent(k), "put "+k+" "+next, k))
	if e != nil {
		return false
	}
	return ok || recovery && j.matches(ctx, prev+exact(k, next)+absent(j.slot(index+1)), k)
}
func (p profile) head(ctx context.Context, index uint64, tip, pin string) bool {
	k := p.slot(index)
	return receipt.MatchString(tip) && nonzero(pin) && p.matches(ctx, exact(k, tip)+absent(p.slot(index+1))+absent(p.identityKey())+absent(consentKey(pin)), k)
}
func (p profile) current(ctx context.Context, index uint64, tip, pin, approval string) bool {
	base := filepath.Join(p.Route.Status, pin)
	var a Enrollment
	raw, e := signedFile(base+".identity", p.Fleet.Identity, "identity", &a)
	if e != nil || a.Tenant != p.Tenant || a.Principal != p.Scope.Principal || a.User != p.Route.User {
		return false
	}
	var b Confirmation
	_, e = signedFile(base+".confirmation", p.Fleet.Consent, "confirmation", &b)
	now := time.Now().Unix()
	if e != nil || b.Profile != pin || b.Identity != hash(raw) || b.Approval != approval || a.Issued <= 0 || a.Issued > b.Issued || b.Issued > now || a.Expires <= now || b.Expires <= now || a.Expires-a.Issued > 86400 || b.Expires-b.Issued > 86400 {
		return false
	}
	return p.head(ctx, index, tip, pin) && time.Now().Unix() < min(a.Expires, b.Expires)
}
func stop(ctx context.Context, mode, file, pin string) error {
	b, e := readPrivate(file, 8192)
	var p profile
	if e != nil || hash(b) != pin || !canonical(b, &p) || !p.routeValid() || !p.fleetValid() {
		return errClosed
	}
	k := consentKey(pin)
	if mode == "revoke-identity" {
		k = p.identityKey()
	}
	ok, e := p.control(ctx, txn(absent(k), "put "+k+" stopped", k))
	if e != nil || !ok && !p.matches(ctx, exact(k, "stopped"), k) {
		return errClosed
	}
	return nil
}
