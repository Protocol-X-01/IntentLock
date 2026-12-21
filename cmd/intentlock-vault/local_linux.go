// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var unsafePath = errors.New("unsafe local path, mode, owner or object type")

// Pin directories and leaves. Local mode implements application-level write-once
// semantics. An administrator can still delete files or change permissions.
func privateDir(p string) (*os.File, error) {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
		return nil, unsafePath
	}
	fd, e := unix.Openat2(unix.AT_FDCWD, p, &unix.OpenHow{Flags: unix.O_DIRECTORY | unix.O_RDONLY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if e != nil {
		return nil, unsafePath
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0700 {
		unix.Close(fd)
		return nil, unsafePath
	}
	return os.NewFile(uintptr(fd), "private"), nil
}
func readFile(dir *os.File, name string, max int) ([]byte, error) {
	fd, e := unix.Openat2(int(dir.Fd()), name, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV})
	if e != nil {
		return nil, unsafePath
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode != unix.S_IFREG|0400 || st.Nlink != 1 || st.Size <= 0 || st.Size > int64(max) {
		return nil, unsafePath
	}
	f, e := os.Open(fmt.Sprintf("/proc/self/fd/%d", fd))
	if e != nil {
		return nil, unsafePath
	}
	defer f.Close()
	b, e := bounded(f, max)
	var after unix.Stat_t
	if e != nil || unix.Fstat(fd, &after) != nil || after.Ctim != st.Ctim || int64(len(b)) != st.Size {
		return nil, unsafePath
	}
	return b, nil
}
func createOnce(dir *os.File, name string, b []byte, reuse bool) error {
	base := int(dir.Fd())
	fd, e := unix.Openat(base, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0400)
	if e != nil {
		return errors.New("unnamed staging unavailable")
	}
	f := os.NewFile(uintptr(fd), "staged")
	defer f.Close()
	if _, e = f.Write(b); e != nil {
		return errors.New("staging failed")
	}
	if e = f.Sync(); e != nil {
		return errors.New("sync failed")
	}
	e = unix.Linkat(fd, "", base, name, unix.AT_EMPTY_PATH)
	if e != nil && !(reuse && e == unix.EEXIST) {
		return errors.New("write-once publication refused")
	}
	if dir.Sync() != nil {
		return errors.New("directory sync failed")
	}
	saved, e := readFile(dir, name, len(b))
	if e != nil || !bytes.Equal(saved, b) {
		return invalid
	}
	return nil
}
func signingKey(dir string, create bool) (ed25519.PrivateKey, error) {
	f, e := privateDir(dir)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	if create {
		seed := make([]byte, ed25519.SeedSize)
		rand.Read(seed)
		defer clear(seed)
		if e = createOnce(f, "signing.seed", seed, false); e != nil {
			return nil, e
		}
	}
	seed, e := readFile(f, "signing.seed", ed25519.SeedSize)
	if e != nil || len(seed) != ed25519.SeedSize {
		return nil, unsafePath
	}
	defer clear(seed)
	return ed25519.NewKeyFromSeed(seed), nil
}

type local struct {
	objects, ledger *os.File
	name            string
}

func openLocal(a, b, name string) (*local, error) {
	if strings.HasPrefix(a+"/", b+"/") || strings.HasPrefix(b+"/", a+"/") || !namePattern.MatchString(name) {
		return nil, unsafePath
	}
	objects, e := privateDir(a)
	if e != nil {
		return nil, e
	}
	ledger, e := privateDir(b)
	if e != nil {
		objects.Close()
		return nil, e
	}
	x, ex := objects.Stat()
	y, ey := ledger.Stat()
	if ex != nil || ey != nil || os.SameFile(x, y) {
		objects.Close()
		ledger.Close()
		return nil, unsafePath
	}
	return &local{objects, ledger, name}, nil
}
func (*local) requiresRetention() bool { return false }
func (l *local) Close()                { l.objects.Close(); l.ledger.Close() }
func (l *local) file(n uint64) string  { return fmt.Sprintf("%s.%012d.head", l.name, n) }
func (l *local) head(ctx context.Context) (checkpoint, error) {
	if ctx.Err() != nil {
		return checkpoint{}, ctx.Err()
	}
	// Fresh directory descriptor for each read, including concurrent readers.
	fd, e := unix.Openat(int(l.ledger.Fd()), ".", unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if e != nil {
		return checkpoint{}, unsafePath
	}
	f := os.NewFile(uintptr(fd), "ledger")
	defer f.Close()
	names, e := f.Readdirnames(100001)
	if e != nil && e != io.EOF || len(names) > 100000 {
		return checkpoint{}, stale
	}
	sort.Strings(names)
	for i, n := range names {
		if l.file(uint64(i+1)) != n {
			return checkpoint{}, stale
		}
	}
	if len(names) == 0 {
		return checkpoint{}, nil
	}
	return l.at(ctx, uint64(len(names)))
}
func (l *local) at(ctx context.Context, n uint64) (checkpoint, error) {
	b, e := readFile(l.ledger, l.file(n), 2048)
	var c checkpoint
	if e != nil || decode(b, &c) != nil || !c.valid() || c.Epoch != n || c.Version != c.Digest {
		return checkpoint{}, stale
	}
	return c, nil
}
func (l *local) stage(ctx context.Context, c checkpoint, b []byte, _ time.Time) (string, error) {
	return c.Digest, createOnce(l.objects, c.Digest+".record", b, true)
}
func (l *local) load(ctx context.Context, c checkpoint) ([]byte, time.Time, error) {
	if c.Version != c.Digest {
		return nil, time.Time{}, invalid
	}
	b, e := readFile(l.objects, c.Digest+".record", maxWire)
	// No external retention guarantee in local mode.
	return b, time.Time{}, e
}
func (l *local) appendCheckpoint(ctx context.Context, c checkpoint) error {
	if ctx.Err() != nil || c.Epoch > 100000 {
		return conflict
	}
	return createOnce(l.ledger, l.file(c.Epoch), canonical(c), false)
}
