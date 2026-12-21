// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"time"

	"golang.org/x/sys/unix"
)

var usage = errors.New("usage: plan-multi TARGETS VAULT PUBLIC | approve-multi KEYDIR TARGETS VAULT | keygen DIR | public DIR | sign KEYDIR VAULT PREVIOUS UTC_UNTIL < text | receipt VAULT PUBLIC < signed | {local OBJECTS LEDGER | aws BUCKET OWNER TABLE_ARN | multi BUCKET OWNER TABLE_ARN AZ_ACCOUNT AZ_CONTAINER B2_REGION B2_BUCKET} VAULT PUBLIC {init | commit PREVIOUS | head | read PIN | audit PIN | check-multi}")

type result struct {
	Mode   string `json:"mode"`
	Action string `json:"action"`
	Vault  string `json:"vault"`
	Pin    string `json:"pin"`
	Until  string `json:"valid_and_retain_until"`
	Text   string `json:"instructions,omitempty"`
}

func command(ctx context.Context, args []string, in io.Reader, log io.Writer, now func() time.Time) ([]byte, error) {
	if len(args) < 2 {
		return nil, usage
	}
	switch args[0] {
	case "plan-multi":
		if len(args) != 10 {
			return nil, usage
		}
		pub, e := publicKey(args[9])
		if e != nil {
			return nil, e
		}
		target, e := plan(args[1:8], args[8], pub)
		if e != nil {
			return nil, e
		}
		return canonical(target), nil
	case "approve-multi":
		if len(args) != 10 {
			return nil, usage
		}
		key, e := signingKey(args[1], false)
		if e != nil {
			return nil, e
		}
		defer clear(key)
		target, e := plan(args[2:9], args[9], key.Public().(ed25519.PublicKey))
		if e != nil {
			return nil, e
		}
		return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, canonical(target)))), nil
	case "keygen", "public":
		if len(args) != 2 {
			return nil, usage
		}
		key, e := signingKey(args[1], args[0] == "keygen")
		if e != nil {
			return nil, e
		}
		defer clear(key)
		return []byte(hex.EncodeToString(key.Public().(ed25519.PublicKey))), nil
	case "receipt":
		if len(args) != 3 {
			return nil, usage
		}
		pub, err := publicKey(args[2])
		if err != nil {
			return nil, err
		}
		b, err := bounded(in, maxWire+1)
		if err != nil {
			return nil, err
		}
		b = bytes.TrimSuffix(b, []byte{'\n'})
		d, err := authenticate(b, args[1], pub)
		if err != nil {
			return nil, err
		}
		c := checkpoint{Epoch: d.Epoch, Digest: hash(b)}
		return []byte(c.pin()), nil
	case "sign":
		if len(args) != 5 {
			return nil, usage
		}
		until, e := time.Parse(time.RFC3339, args[4])
		if e != nil || until.UTC().Format(time.RFC3339) != args[4] || !until.After(now()) || until.After(now().AddDate(10, 0, 0)) {
			return nil, errors.New("expected future UTC deadline to whole seconds within ten years")
		}
		text, e := bounded(in, maxText)
		if e != nil {
			return nil, e
		}
		key, e := signingKey(args[1], false)
		if e != nil {
			return nil, e
		}
		defer clear(key)
		return sign(key, args[2], args[3], until, text)
	}

	mode := args[0]
	start := 3
	if mode == "aws" {
		start = 4
	} else if mode == "multi" {
		start = 8
	} else if mode != "local" {
		return nil, usage
	}
	if len(args) < start+3 {
		return nil, usage
	}
	name, action := args[start], args[start+2]
	pub, e := publicKey(args[start+1])
	if e != nil || !namePattern.MatchString(name) {
		return nil, usage
	}
	pin := ""
	switch action {
	case "init", "head", "check-multi":
		if action == "check-multi" && mode != "multi" {
			return nil, usage
		}
		if len(args) != start+3 {
			return nil, usage
		}
		if action == "init" {
			pin = "genesis"
		}
	case "commit", "read", "audit":
		if len(args) != start+4 {
			return nil, usage
		}
		pin = args[start+3]
		if n, e := previous(pin); e != nil || n == 0 {
			return nil, stale
		}
	default:
		return nil, usage
	}
	v := vault{name: name, pub: pub, now: now}
	if mode == "local" {
		l, err := openLocal(args[1], args[2], name)
		if err != nil {
			return nil, err
		}
		defer l.Close()
		v.store = l
	} else if mode == "multi" {
		v.store, e = multiBackend(args[1:start], name, pub)
		if e != nil {
			return nil, e
		}
	} else {
		v.store, e = cloudBackend(args[1], args[2], args[3], name)
		if e != nil {
			return nil, e
		}
	}
	scope := ""
	if m, ok := v.store.(*multi); ok {
		scope = m.scope
	}
	audit := func(stage, receipt string) error {
		if json.NewEncoder(log).Encode(map[string]string{"deployment_sha256": scope, "time": now().UTC().Format(time.RFC3339Nano), "mode": mode, "vault": name, "action": action, "stage": stage, "pin": receipt}) != nil {
			return errors.New("audit sink unavailable")
		}
		return nil
	}
	if e = audit("begin", pin); e != nil {
		return nil, e
	}
	if action == "check-multi" {
		if err := audit("configuration_only", ""); err != nil {
			return nil, err
		}
		return canonical(map[string]string{"check": "configuration_only", "deployment_sha256": scope, "vault": name}), nil
	}
	var c checkpoint
	var d document
	if action == "init" || action == "commit" {
		b, err := bounded(in, maxWire+1)
		if err != nil {
			return nil, err
		}
		b = bytes.TrimSuffix(b, []byte{'\n'})
		c, e = v.commit(ctx, pin, b)
		if e == nil {
			d, e = authenticate(b, name, pub)
		}
	} else {
		c, d, e = v.read(ctx, pin, action == "audit")
	}
	if e != nil {
		return nil, e
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	r := result{Mode: mode, Action: action, Vault: name, Pin: c.pin(), Until: time.Unix(d.Until, 0).UTC().Format(time.RFC3339)}
	if action == "read" {
		r.Text = d.Text
	}
	if err := audit("verified", r.Pin); err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if action == "read" && now().Unix() >= d.Until {
		return nil, expired
	}
	return canonical(r), nil
}
func run(ctx context.Context, args []string, in io.Reader, out, log io.Writer) int {
	b, e := command(ctx, args, in, log, time.Now)
	if e != nil {
		_ = json.NewEncoder(log).Encode(map[string]string{"failure": e.Error()})
		return 1
	}
	if _, e = out.Write(append(b, '\n')); e != nil {
		return 1
	}
	return 0
}
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), unix.SIGTERM, unix.SIGINT)
	deadline, cancel := context.WithTimeout(ctx, 2*time.Minute)
	// Bound blocked pipes as well as provider calls. On interruption the
	// operator must reconcile any in-flight publication against its receipt.
	done := make(chan int, 1)
	go func() { done <- run(deadline, os.Args[1:], os.Stdin, os.Stdout, os.Stderr) }()
	code := 1
	select {
	case code = <-done:
	case <-deadline.Done():
	}
	cancel()
	stop()
	os.Exit(code)
}
