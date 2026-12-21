// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"time"
)

func loadPolicy(dir, pin string) (drPolicy, error) {
	var p drPolicy
	d, e := privateDir(dir)
	if e != nil {
		return p, e
	}
	defer d.Close()
	b, e := readFile(d, "policy.json", 32768)
	if e != nil || hash(b) != pin || decode(b, &p) != nil || !p.valid() {
		return drPolicy{}, invalid
	}
	return p, nil
}
func line(ctx context.Context, r *bufio.Reader, v any) error {
	done := make(chan []byte, 1)
	go func() {
		b, e := r.ReadSlice('\n')
		if e != nil {
			done <- nil
			return
		}
		done <- bytes.Clone(b[:len(b)-1])
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case b := <-done:
		return decode(b, v)
	}
}
func round(ctx context.Context, in *bufio.Reader, out io.Writer, p drPolicy, pin, action string, site int, parent string) (challenge, evidence, error) {
	q := p.ask(pin, action, site, time.Now().Unix())
	q.Parent = parent
	var ev evidence
	timeout, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	if json.NewEncoder(out).Encode(q) != nil || line(timeout, in, &ev) != nil || timeout.Err() != nil || !q.approved(p, ev, time.Now().Unix()) {
		return q, ev, invalid
	}
	return q, ev, nil
}
func issueVote(ctx context.Context, p drPolicy, h history, args []string, r *bufio.Reader, out io.Writer) error {
	var req request
	if line(ctx, r, &req) != nil {
		return invalid
	}
	q := req.Challenge
	if !q.valid(p, time.Now().Unix()) || q.Tip != h.tip() || q.Action != args[1] || strconv.Itoa(q.Site) != args[2] {
		return invalid
	}
	k, e := signingKey(args[0], false)
	if e != nil {
		return e
	}
	defer clear(k)
	key := hex.EncodeToString(k.Public().(ed25519.PublicKey))
	role := args[3]
	switch role {
	case "custodian":
		if !slices.Contains(p.Custodians, key) || len(req.Custodians) != 0 {
			return invalid
		}
	case "witness":
		if !slices.Contains(p.Witnesses, key) || !q.quorum(req.Custodians, p.Custodians, "custodian", 2) {
			return invalid
		}
		d, e := privateDir(args[0])
		if e != nil {
			return e
		}
		defer d.Close()
		if e = advance(d, q.Policy, h); e != nil {
			return e
		}
	default:
		return invalid
	}
	if ctx.Err() != nil || !q.valid(p, time.Now().Unix()) || time.Now().Unix() >= h.until {
		return expired
	}
	return json.NewEncoder(out).Encode(q.cast(k, role))
}

type report struct {
	Initial                   challenge
	Authorization             evidence
	Result, Mode, Policy, Tip string
	Site                      int
	ExecutionAuthorized       bool
	Challenge                 challenge
	Evidence                  evidence
}

func dr(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	if len(args) < 3 {
		return invalid
	}
	op := args[0]
	p, e := loadPolicy(args[1], args[2])
	if e != nil {
		return e
	}
	if op == "enroll" && len(args) == 4 {
		k, e := signingKey(args[3], false)
		if e != nil {
			return e
		}
		defer clear(k)
		if !slices.Contains(p.Witnesses, hex.EncodeToString(k.Public().(ed25519.PublicKey))) {
			return invalid
		}
		d, e := privateDir(args[3])
		if e != nil {
			return e
		}
		defer d.Close()
		return createOnce(d, "policy", []byte(args[2]), false)
	}
	if len(args) < 6 {
		return invalid
	}
	pin := args[3]
	d, e := privateDir(args[4])
	if e != nil {
		return e
	}
	defer d.Close()
	r := bufio.NewReaderSize(in, 32768)
	if (op == "custodian" || op == "witness") && len(args) == 8 {
		h, e := p.archive(ctx, d, pin)
		if e != nil {
			return e
		}
		return issueVote(ctx, p, h, []string{args[5], args[6], args[7], op}, r, out)
	}
	site, e := strconv.Atoi(args[5])
	if len(args) != 6 || e != nil || args[5] != strconv.Itoa(site) || site < 0 || site >= len(p.Sites) {
		return invalid
	}
	v, closeSite, e := p.open(site)
	if e != nil {
		return e
	}
	defer closeSite()
	if op == "export" {
		h, e := p.capture(ctx, v, pin)
		if e != nil {
			return e
		}
		for i, b := range h.records {
			if ctx.Err() != nil || createOnce(d, recordName(uint64(i+1)), b, true) != nil {
				return conflict
			}
		}
		if _, e = p.archive(ctx, d, pin); e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(map[string]string{"result": "unwitnessed_export", "tip": pin})
	}
	if op != "restore" && op != "audit" {
		return invalid
	}
	h, e := p.archive(ctx, d, pin)
	if e != nil {
		return e
	}
	if op == "audit" {
		if _, e = p.capture(ctx, v, pin); e != nil {
			return e
		}
	}
	q, ev, e := round(ctx, r, out, p, pin, op, site, "")
	if e != nil {
		return e
	}
	if op == "restore" {
		// A timeout can leave an exact prefix. Retry only under a new challenge.
		limited, cancel := context.WithDeadline(ctx, time.Unix(q.Expires, 0))
		e = p.restore(limited, v, h)
		cancel()
		if e != nil {
			return e
		}
	} else if _, e = p.capture(ctx, v, pin); e != nil {
		return e
	}
	// An old authorisation cannot certify a completed restore. Challenge after the readback.
	initial, authorization := q, ev
	q, ev, e = round(ctx, r, out, p, pin, "confirm", site, hash(canonical(initial)))
	if e != nil {
		return e
	}
	if _, e = p.capture(ctx, v, pin); e != nil || ctx.Err() != nil || !q.approved(p, ev, time.Now().Unix()) {
		return stale
	}
	return json.NewEncoder(out).Encode(report{initial, authorization, "verified_offline", p.Mode, q.Policy, pin, site, false, q, ev})
}
func main() {
	signalCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, unix.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(signalCtx, 10*time.Minute)
	defer cancel()
	if dr(ctx, os.Args[1:], os.Stdin, os.Stdout) != nil {
		fmt.Fprintln(os.Stderr, "recovery withheld; preserve prior receipts, inspect partial writes and reconcile before retry")
		os.Exit(1)
	}
}
