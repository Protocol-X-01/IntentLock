// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var runnerPin, workerPin, vaultPin string

type profile struct {
	Tenant, Stream, Vault, Public, Key, Outbox, Until, Mode string
	Targets                                                 []string
}
type Journal struct {
	profile
	scope, prev, exe string
	dir              *os.File
}

var vaultName = regexp.MustCompile("^history-[a-z0-9-]{1,55}$")
var receipt = regexp.MustCompile("^[1-9][0-9]{0,11}:[0-9a-f]{64}$")

func (p profile) valid() bool {
	until, e := time.Parse(time.RFC3339, p.Until)
	if e != nil || until.UTC().Format(time.RFC3339) != p.Until || !until.After(time.Now()) || !identifier.MatchString(p.Tenant) || !identifier.MatchString(p.Stream) || !vaultName.MatchString(p.Vault) || !validHex(p.Public, 32) || !absolute(p.Key) || !absolute(p.Outbox) || p.Key == p.Outbox {
		return false
	}
	n := map[string]int{"local": 2, "aws": 3, "multi": 7}[p.Mode]
	if n == 0 || len(p.Targets) != n {
		return false
	}
	paths := map[string]bool{p.Key: true, p.Outbox: true}
	for _, v := range p.Targets {
		if v == "" || strings.ContainsRune(v, 0) {
			return false
		}
		if p.Mode == "local" {
			if !absolute(v) || paths[v] {
				return false
			}
			paths[v] = true
		}
	}
	return true
}
func (j *Journal) call(ctx context.Context, in []byte, args ...string) ([]byte, error) {
	b, e := os.ReadFile(j.exe)
	if e != nil || hash(b) != vaultPin {
		return nil, errClosed
	}
	cmd := exec.CommandContext(ctx, j.exe, args...)
	cmd.Env = []string{"LANG=C", "GOMAXPROCS=2"}
	if args[0] == "aws" || args[0] == "multi" {
		for _, s := range os.Environ() {
			if strings.HasPrefix(s, "INTENTLOCK_") {
				cmd.Env = append(cmd.Env, s)
			}
		}
	}
	var out bounded
	cmd.Stdin = bytes.NewReader(in)
	cmd.Stdout = &out
	cmd.Stderr = os.Stderr
	if cmd.Run() != nil {
		return nil, errClosed
	}
	return bytes.TrimSuffix(out.buf.Bytes(), []byte{'\n'}), nil
}
func (j *Journal) backend(ctx context.Context, in []byte, action, pin string) (string, string, error) {
	args := append([]string{j.Mode}, j.Targets...)
	args = append(args, j.Vault, j.Public, action)
	if action != "init" {
		args = append(args, pin)
	}
	b, e := j.call(ctx, in, args...)
	var r struct {
		Mode, Action, Vault, Pin, Instructions string
		Until                                  string `json:"valid_and_retain_until"`
	}
	if e != nil || json.Unmarshal(b, &r) != nil || r.Mode != j.Mode || r.Action != action || r.Vault != j.Vault || r.Until != j.Until || !receipt.MatchString(r.Pin) {
		return "", "", errClosed
	}
	return r.Pin, r.Instructions, nil
}
func (j *Journal) audit(ctx context.Context, pin string) error {
	got, _, e := j.backend(ctx, nil, "audit", pin)
	if e != nil || got != pin {
		return errClosed
	}
	return nil
}
func (j *Journal) load(ctx context.Context) (checkpoint, error) {
	var c checkpoint
	if j.audit(ctx, j.prev) != nil {
		return c, errClosed
	}
	got, text, e := j.backend(ctx, nil, "read", j.prev)
	if e != nil || got != j.prev || !canonical([]byte(text), &c) || !c.valid(j.scope, time.Now().Unix()) {
		return checkpoint{}, errClosed
	}
	return c, nil
}
func (j *Journal) name() string { return hash([]byte(j.scope+"/"+j.prev)) + ".signed" }

// Publish an immutable proposal before starting a potentially ambiguous commit.
func (j *Journal) save(raw []byte) error {
	f, e := os.CreateTemp(j.Outbox, ".draft-")
	if e != nil {
		return errClosed
	}
	defer os.Remove(f.Name())
	_, e = f.Write(raw)
	if e == nil {
		e = f.Sync()
	}
	if f.Close() != nil || e != nil {
		return errClosed
	}
	fd := int(j.dir.Fd())
	if unix.Renameat2(fd, filepath.Base(f.Name()), fd, j.name(), unix.RENAME_NOREPLACE) != nil || j.dir.Sync() != nil {
		return errClosed
	}
	return nil
}
func (j *Journal) commit(ctx context.Context, c *checkpoint) (string, error) {
	var raw []byte
	var e error
	recovery := c == nil
	if recovery {
		raw, e = readPrivate(filepath.Join(j.Outbox, j.name()), 400<<10)
	} else {
		if !c.valid(j.scope, time.Now().Unix()) {
			return "", errClosed
		}
		text, _ := json.Marshal(c)
		raw, e = j.call(ctx, text, "sign", j.Key, j.Vault, j.prev, j.Until)
	}
	if e != nil {
		return "", errClosed
	}
	r, e := j.call(ctx, raw, "receipt", j.Vault, j.Public)
	next := string(r)
	var env struct {
		Record struct {
			Previous, Text string
			Until          int64 `json:"valid_and_retain_until_unix"`
		}
	}
	var state checkpoint
	if e != nil || !receipt.MatchString(next) || json.Unmarshal(raw, &env) != nil || env.Record.Previous != j.prev || time.Unix(env.Record.Until, 0).UTC().Format(time.RFC3339) != j.Until || !canonical([]byte(env.Record.Text), &state) || !state.valid(j.scope, time.Now().Unix()) {
		return "", errClosed
	}
	if recovery {
		if j.audit(ctx, next) == nil {
			return next, nil
		}
		if j.prev != "genesis" {
			if _, e = j.load(ctx); e != nil {
				return "", errClosed
			}
		}
	} else if j.save(raw) != nil {
		return "", errClosed
	}
	action := "commit"
	if j.prev == "genesis" {
		action = "init"
	}
	got, _, e := j.backend(ctx, raw, action, j.prev)
	if e != nil || got != next || j.audit(ctx, next) != nil {
		return "", errClosed
	}
	return next, nil
}
func (j *Journal) record(ctx context.Context, s scope, a evidence, t *Trace) error {
	c, e := j.load(ctx)
	if e != nil || !s.active() {
		return errClosed
	}
	now := time.Now().Unix()
	if now < c.Updated {
		return errClosed
	}
	d := c.advance(observe(t, a, s.policy.Tool, now))
	d.Receipt = j.prev
	if d.Recorded {
		d.Receipt, e = j.commit(ctx, &c)
		if e != nil {
			return errClosed
		}
	} else if j.audit(ctx, j.prev) != nil {
		return errClosed
	}
	if d.Local || d.Across || d.Repeated || d.Incomplete {
		t.Queue = "manual_review"
	}
	t.History = d
	return nil
}
func run(ctx context.Context, a []string) error {
	if len(a) != 4 && len(a) != 6 {
		return errClosed
	}
	mode, file, pin, prev := a[0], a[1], a[2], a[3]
	if (mode == "review") != (len(a) == 6) || prev != "genesis" && !receipt.MatchString(prev) || prev == "genesis" && mode != "init" && mode != "recover" {
		return errClosed
	}
	raw, e := readPrivate(file, 8192)
	var p profile
	if e != nil || hash(raw) != pin || !canonical(raw, &p) || !p.valid() {
		return errClosed
	}
	exe, e := os.Executable()
	if e != nil {
		return errClosed
	}
	dir := filepath.Dir(exe)
	lock, e := secureOpen(p.Outbox, true)
	if e != nil {
		return errClosed
	}
	defer lock.Close()
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return errClosed
	}
	j := Journal{p, hash([]byte("IntentLock/history/v1/" + pin + "/" + workerPin)), prev, filepath.Join(dir, "intentlock-vault"), lock}
	var result string
	switch mode {
	case "init":
		if prev != "genesis" {
			return errClosed
		}
		result, e = j.commit(ctx, &checkpoint{Scope: j.scope, Updated: time.Now().Unix()})
	case "recover":
		result, e = j.commit(ctx, nil)
	case "audit":
		_, e = j.load(ctx)
		result = prev
	case "review":
		s, err := load(a[4], a[5])
		if err != nil || s.policy.Tenant != p.Tenant || s.policy.Publisher == p.Public || s.policy.Reviewer == p.Public {
			return errClosed
		}
		if _, err = os.Lstat(filepath.Join(p.Outbox, j.name())); !os.IsNotExist(err) {
			return errClosed
		}
		session := newSession(s, dir)
		session.journal = &j
		t, err := session.review(ctx)
		if err != nil {
			return errClosed
		}
		return json.NewEncoder(os.Stdout).Encode(t)
	default:
		return errClosed
	}
	if e != nil {
		return errClosed
	}
	_, e = fmt.Println(result)
	return e
}
func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if run(ctx, os.Args[1:]) != nil {
		fmt.Fprintln(os.Stderr, "history unavailable; verify scope and receipt, reconcile pending proposals")
		os.Exit(1)
	}
}
