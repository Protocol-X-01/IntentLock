// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strconv"
	"time"
	"unicode/utf8"
)

// Require a dedicated launcher pipe. Never hold the revocation lock behind a blocked writer.
func emit(v any) error {
	raw, e := json.Marshal(v)
	if e != nil || len(raw) >= 4096 {
		return errClosed
	}
	fd := int(os.Stdout.Fd())
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
		return errClosed
	}
	flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if e != nil {
		return errClosed
	}
	if flags&unix.O_NONBLOCK == 0 {
		if unix.SetNonblock(fd, true) != nil {
			return errClosed
		}
		defer unix.SetNonblock(fd, false)
	}
	n, e := unix.Write(fd, append(raw, '\n'))
	if e != nil || n != len(raw)+1 {
		return errClosed
	}
	return nil
}
func (j *Journal) recheck(ctx context.Context, pin string) error {
	c, e := j.load(ctx)
	if e != nil || c.Stopped || c.Reconciled == "" || c.Count != uint64(len(j.Route.Steps)+1) {
		return errClosed
	}
	gate := liveGate{j.Route.Status, j.Route.Revoker, pin, c.Approval, c.FinalEvent, c.LeaseStart}
	lock, e := gate.check()
	if e != nil {
		return errClosed
	}
	defer lock.Close()
	if ctx.Err() != nil || time.Now().Unix() >= c.NotAfter {
		return errClosed
	}
	return emit(outcome{verdict: verdict{Receipt: j.prev, Review: true, Index: c.Count, Reason: "prior_action_hint"}, Queue: "workflow_review", Binding: c.Prefix, Trial: "status_rechecked"})
}

// Offline preview of untrusted material. The key and the signature operation stay outside IntentLock.
func preview(file, pin, dir string) error {
	b, e := readPrivate(file, 8192)
	var p profile
	if e != nil || hash(b) != pin || !canonical(b, &p) || !p.valid() || !absolute(dir) {
		return errClosed
	}
	raw, e := readPrivate(filepath.Join(dir, "event.approval"), 4096)
	var a Approval
	now := time.Now().Unix()
	r := p.Route
	if e != nil || !canonical(raw, &a) || a.Profile != pin || a.Task != p.Scope.Task || a.Source != r.Source || a.Tenant != p.Tenant || a.Principal != p.Scope.Principal || !a.Approved || digestJSON(a.Steps) != digestJSON(r.Steps) || a.Issued <= 0 || a.Issued > now || a.Expires <= now || a.Expires-a.Issued > 86400 {
		return errClosed
	}
	read := func(name, digest string) (string, error) {
		data, e := readPrivate(filepath.Join(dir, name), 32768)
		if e != nil || len(data) == 0 || !utf8.Valid(data) || hash(data) != digest {
			return "", errClosed
		}
		return strconv.QuoteToASCII(string(data)), nil
	}
	task, e := read("event.task", a.Task)
	if e != nil {
		return errClosed
	}
	text := fmt.Sprintf("Profile %s\nSigner %s\nTenant %s / %s\nTask %s\nSource %s\nExpires %s\n", pin, r.User, p.Tenant, a.Principal, task, a.Source, time.Unix(a.Expires, 0).UTC().Format(time.RFC3339))
	for i, s := range r.Steps {
		body, e := read(fmt.Sprintf("payload-%d", i+1), s.Payload)
		if e != nil {
			return errClosed
		}
		text += fmt.Sprintf("%d. %s %s version %s payload %s\n", i+1, s.Relation, s.Object, s.Version, body)
	}
	_, e = fmt.Printf("%sApproval SHA256 %s\n", text, hash(raw))
	return e
}
