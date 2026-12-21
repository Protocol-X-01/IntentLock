// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxHistory = 2048
const maxArchive = 128 << 20

type drPolicy struct {
	Vault, Public, Genesis, Mode string
	Sites                        [][]string
	Custodians, Witnesses        []string
}

func (p drPolicy) valid() bool {
	n, e := previous(p.Genesis)
	if e != nil || n != 1 || !namePattern.MatchString(p.Vault) || len(p.Sites) != 3 || len(p.Custodians) != 3 || len(p.Witnesses) != 4 {
		return false
	}
	seen := map[string]bool{}
	for _, role := range [][]string{{p.Public}, p.Custodians, p.Witnesses} {
		for _, key := range role {
			if !digestPattern.MatchString(key) || key == strings.Repeat("0", 64) || seen[key] {
				return false
			}
			seen[key] = true
		}
	}
	pub, _ := publicKey(p.Public)
	resources := map[string]bool{}
	for _, s := range p.Sites {
		switch p.Mode {
		case "multi":
			if _, e := plan(s, p.Vault, pub); e != nil {
				return false
			}
			m := tableRE.FindStringSubmatch(s[2])
			for _, id := range []string{"account/" + s[1], "account/" + m[2], "region/" + m[1], "s3/" + s[0], "ledger/" + s[2], "azure/" + s[3], "b2/" + s[6]} {
				if resources[id] {
					return false
				}
				resources[id] = true
			}
		case "local-lab":
			if len(s) != 2 {
				return false
			}
			for _, d := range s {
				if !filepath.IsAbs(d) || filepath.Clean(d) != d || d == "/" || strings.ContainsRune(d, 0) {
					return false
				}
				for prior := range resources {
					if strings.HasPrefix(prior+"/", d+"/") || strings.HasPrefix(d+"/", prior+"/") {
						return false
					}
				}
				resources[d] = true
			}
		default:
			return false
		}
	}
	return true
}
func (p drPolicy) open(i int) (vault, func(), error) {
	if !p.valid() || i < 0 || i >= len(p.Sites) {
		return vault{}, nil, invalid
	}
	pub, _ := publicKey(p.Public)
	v := vault{name: p.Vault, pub: pub, now: time.Now}
	s := p.Sites[i]
	if p.Mode == "multi" {
		b, e := multiBackend(s, p.Vault, pub)
		v.store = b
		return v, func() {}, e
	}
	l, e := openLocal(s[0], s[1], p.Vault)
	if e != nil {
		return vault{}, nil, e
	}
	v.store = l
	return v, l.Close, nil
}

type history struct {
	pins    []string
	records [][]byte
	until   int64
}

func (h history) tip() string    { return h.pins[len(h.pins)-1] }
func recordName(i uint64) string { return fmt.Sprintf("%012d.record", i) }

// Check every original signature, parent, epoch and active retention deadline.
// Never use a provider's current head as the external trust pin.
func (p drPolicy) chain(ctx context.Context, pin string, now func() time.Time, read func(uint64) ([]byte, error)) (history, error) {
	n, e := previous(pin)
	if e != nil || n == 0 || n > maxHistory {
		return history{}, stale
	}
	pub, e := publicKey(p.Public)
	if e != nil {
		return history{}, e
	}
	h := history{pins: []string{"genesis"}, until: 253402300799}
	total := 0
	for i := uint64(1); i <= n; i++ {
		if ctx.Err() != nil {
			return history{}, ctx.Err()
		}
		b, e := read(i)
		total += len(b)
		if e != nil || total > maxArchive {
			return history{}, invalid
		}
		d, e := authenticate(b, p.Vault, pub)
		if e != nil || d.Epoch != i || d.Previous != h.tip() {
			return history{}, invalid
		}
		h.until = min(h.until, d.Until)
		c := checkpoint{Epoch: i, Digest: hash(b)}
		if i == 1 && c.pin() != p.Genesis {
			return history{}, stale
		}
		h.pins = append(h.pins, c.pin())
		h.records = append(h.records, b)
	}
	if h.tip() != pin || now().Unix() >= h.until {
		return history{}, stale
	}
	return h, nil
}
func (p drPolicy) archive(ctx context.Context, d *os.File, pin string) (history, error) {
	return p.chain(ctx, pin, time.Now, func(i uint64) ([]byte, error) { return readFile(d, recordName(i), maxWire) })
}
func (p drPolicy) capture(ctx context.Context, v vault, pin string) (history, error) {
	first, e := v.store.head(ctx)
	if e != nil || !first.valid() || first.pin() != pin || p.Mode == "multi" && !v.store.requiresRetention() {
		return history{}, stale
	}
	h, e := p.chain(ctx, pin, v.now, func(i uint64) ([]byte, error) {
		c, e := v.store.at(ctx, i)
		if e != nil || !c.valid() || c.Epoch != i || i == first.Epoch && c != first {
			return nil, stale
		}
		b, until, e := v.store.load(ctx, c)
		if e != nil || hash(b) != c.Digest {
			return nil, invalid
		}
		d, e := authenticate(b, p.Vault, v.pub)
		if e != nil || (v.store.requiresRetention() || !until.IsZero()) && until.Before(time.Unix(d.Until, 0)) {
			return nil, invalid
		}
		return b, nil
	})
	if e != nil {
		return history{}, e
	}
	last, e := v.store.head(ctx)
	if e != nil || last != first || ctx.Err() != nil || v.now().Unix() >= h.until {
		return history{}, stale
	}
	return h, nil
}
func (p drPolicy) restore(ctx context.Context, v vault, h history) error {
	if len(h.records) == 0 || v.now().Unix() >= h.until || p.Mode == "multi" && !v.store.requiresRetention() {
		return invalid
	}
	head, e := v.store.head(ctx)
	if e != nil || head.Epoch >= uint64(len(h.pins)) || head.pin() != h.pins[head.Epoch] || head.Epoch == 0 && head != (checkpoint{}) {
		return stale
	}
	if head.Epoch > 0 {
		if _, e = p.capture(ctx, v, head.pin()); e != nil {
			return e
		}
	}
	for i := int(head.Epoch); i < len(h.records); i++ {
		if v.now().Unix() >= h.until || ctx.Err() != nil {
			return expired
		}
		c, e := v.commit(ctx, h.pins[i], h.records[i])
		if e != nil || c.pin() != h.pins[i+1] {
			return conflict
		}
	}
	_, e = p.capture(ctx, v, h.tip())
	return e
}
