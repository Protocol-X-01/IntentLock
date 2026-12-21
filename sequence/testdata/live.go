// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"time"
)

// Lease authorizes only one exact event and consent. Revocation is terminal for this profile.
type Lease struct {
	Profile, Approval, Event string
	Active                   bool
	Issued, Expires          int64
}
type liveGate struct {
	dir, key, pin, approval, event string
	issued                         int64
}

func (g liveGate) check() (*os.File, error) {
	d, e := secureOpen(g.dir, true)
	if e != nil {
		return nil, errClosed
	}
	fail := func() (*os.File, error) { d.Close(); return nil, errClosed }
	fd := int(d.Fd())
	if unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB) != nil {
		return fail()
	}
	var st unix.Stat_t
	if unix.Fstatat(fd, g.pin+".revoked", &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return fail()
	}
	var l Lease
	_, e = signedFile(filepath.Join(g.dir, g.pin+".lease"), g.key, "lease", &l)
	now := time.Now().Unix()
	if e != nil || !l.Active || l.Profile != g.pin || l.Approval != g.approval || l.Event != g.event || l.Issued < g.issued || !fresh(l.Issued, l.Expires, now) || l.Expires-l.Issued > 15 {
		return fail()
	}
	return d, nil
}
func (g liveGate) active() bool {
	d, e := g.check()
	if e != nil {
		return false
	}
	return d.Close() == nil
}
func revoke(file, pin string) error {
	raw, e := readPrivate(file, 8192)
	var p profile
	if e != nil || hash(raw) != pin || !canonical(raw, &p) || !p.routeValid() {
		return errClosed
	}
	d, e := secureOpen(p.Route.Status, true)
	if e != nil {
		return errClosed
	}
	defer d.Close()
	fd := int(d.Fd())
	if unix.Flock(fd, unix.LOCK_EX) != nil {
		return errClosed
	}
	f, e := unix.Openat(fd, pin+".revoked", unix.O_CLOEXEC|unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW, 0600)
	if e == nil {
		syncErr := unix.Fsync(f)
		if unix.Close(f) != nil || syncErr != nil {
			return errClosed
		}
	} else if e != unix.EEXIST {
		return errClosed
	}
	return d.Sync()
}
