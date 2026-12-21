// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSealedMemory(t *testing.T) {
	fd, e := createMemory()
	must(t, e)
	defer unix.Close(fd)
	original := []byte("reviewed")
	frozen, e := seal(fd, original)
	must(t, e)
	defer unix.Munmap(frozen)
	original[0] = 'X'
	_, e = unix.Pwrite(fd, []byte("changed!"), 0)
	if !errors.Is(e, unix.EPERM) {
		t.Fatalf("pwrite %v", e)
	}
	for _, n := range []int64{1, 9000} {
		if e = unix.Ftruncate(fd, n); !errors.Is(e, unix.EPERM) {
			t.Fatalf("truncate %v", e)
		}
	}
	if _, e = unix.Mmap(fd, 0, 8, unix.PROT_WRITE|unix.PROT_READ, unix.MAP_SHARED); !errors.Is(e, unix.EPERM) {
		t.Fatalf("writable mapping %v", e)
	}
	if string(frozen) != "reviewed" {
		t.Fatal("sealed bytes changed")
	}
}

func TestArchiveLimits(t *testing.T) {
	d, fd := fixture(t)
	b, e := capture(fd)
	must(t, e)
	r, e := parseArchive(b)
	must(t, e)
	if len(r) != 0 {
		t.Fatal("empty tree")
	}
	must(t, os.WriteFile(d+"/big", nil, 0600))
	must(t, os.Truncate(d+"/big", maxFile))
	b, e = capture(fd)
	must(t, e)
	r, e = parseArchive(b)
	must(t, e)
	if len(r) != 1 || len(r[0].data) != maxFile {
		t.Fatal("wrong size")
	}
	if _, e = view(r, "snap-read", "big"); e == nil {
		t.Fatal("large preview")
	}
	must(t, os.Truncate(d+"/big", maxFile+1))
	if _, e = capture(fd); e == nil {
		t.Fatal("oversize")
	}
	for _, name := range []string{"big", "b", "c", "d"} {
		f, e := os.Create(d + "/" + name)
		must(t, e)
		must(t, f.Truncate(maxFile))
		must(t, f.Close())
	}
	if _, e = capture(fd); e == nil {
		t.Fatal("aggregate limit")
	}
}
func TestArchiveRefusals(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(string) error
	}{
		{"symlink", func(d string) error { return os.Symlink("/etc", d+"/a") }},
		{"hardlink", func(d string) error { must(t, os.WriteFile(d+"/a", nil, 0600)); return os.Link(d+"/a", d+"/b") }},
		{"fifo", func(d string) error { return unix.Mkfifo(d+"/p", 0600) }},
		{"invalid", func(d string) error { return os.WriteFile(d+"/\xff", nil, 0600) }},
		{"depth", func(d string) error { return os.MkdirAll(d+strings.Repeat("/d", 65), 0700) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, fd := fixture(t)
			must(t, tc.setup(d))
			if _, e := capture(fd); e == nil {
				t.Fatal("accepted")
			}
		})
	}
}
func packed(rs ...record) []byte {
	b := binary.BigEndian.AppendUint32([]byte(magic), uint32(len(rs)))
	for _, r := range rs {
		b = append(b, r.tag)
		b = binary.BigEndian.AppendUint16(b, uint16(len(r.name)))
		b = binary.BigEndian.AppendUint32(b, uint32(len(r.data)))
		b = append(b, r.name...)
		b = append(b, r.data...)
	}
	return b
}
func TestMalformedArchive(t *testing.T) {
	a := record{"a", 'f', []byte("t")}
	b := record{"b", 'x', nil}
	child := record{"a/c", 'f', nil}
	good := packed(a, b)
	for n := 0; n < len(good); n++ {
		if _, e := parseArchive(good[:n]); e == nil {
			t.Fatal("truncated", n)
		}
	}
	for _, s := range []string{"", ".", "..", "../a", "/a", "a/../b", "a//b", "a\x00b", "\xff", strings.Repeat("z", 256)} {
		if _, e := parseArchive(packed(record{s, 'f', nil})); e == nil {
			t.Fatal("path accepted", s)
		}
	}
	for i, v := range [][]byte{packed(a, a), packed(b, a), packed(child), packed(a, child), packed(record{"x", 'd', []byte("a")}), packed(record{"x", '?', nil}), append(good, 'b'), binary.BigEndian.AppendUint32([]byte(magic), 0xffffffff)} {
		if _, e := parseArchive(v); e == nil {
			t.Fatal("accepted", i)
		}
	}
}
func FuzzArchive(f *testing.F) {
	f.Add(packed())
	f.Add(packed(record{"x", 'd', nil}, record{"x/y", 'x', []byte("safe")}))
	f.Add([]byte(magic))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, e := parseArchive(b)
		if e == nil && !bytes.Equal(b, packed(r...)) {
			t.Fatal("noncanonical archive")
		}
	})
}
func TestSnapshotCLI(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "intentlock")
	build := exec.Command("go", "build", "-buildvcs=false", "-trimpath", "-o", bin, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, e := build.CombinedOutput(); e != nil {
		t.Fatalf("%v %s", e, out)
	}
	d, store := t.TempDir(), t.TempDir()
	must(t, os.Chmod(store, 0700))
	invoke := func(ok bool, args ...string) report {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Dir = d
		cmd.Env = []string{"HOME=" + d}
		var errout bytes.Buffer
		cmd.Stderr = &errout
		b, e := cmd.Output()
		var r report
		if !ok {
			if x, yes := e.(*exec.ExitError); !yes || x.ExitCode() != 1 || len(b) > 0 {
				t.Errorf("unexpected result %v %v %s", args, e, errout.String())
			}
			return r
		}
		if e != nil || json.Unmarshal(b, &r) != nil || r.Trust != "untrusted" || !validID(r.Snapshot) {
			t.Errorf("failed %v %v %s", args, e, errout.String())
		}
		return r
	}
	must(t, os.MkdirAll(d+"/.claude/empty", 0700))
	must(t, os.WriteFile(d+"/.claude/settings.json", []byte("old\n\x1b[2J😀"), 0600))
	must(t, os.WriteFile(d+"/binary", []byte{0, 255}, 0700))
	must(t, os.WriteFile(d+"/empty", nil, 0600))
	invoke(false, "snapshot", d, d)
	invoke(false, "snapshot", d, d+"/.claude")
	must(t, os.Chmod(store, 0755))
	invoke(false, "snapshot", d, store)
	must(t, os.Chmod(store, 0700))
	must(t, os.Symlink(store, d+"/alias"))
	invoke(false, "snapshot", d, store)
	entries, e := os.ReadDir(store)
	must(t, e)
	if len(entries) != 0 {
		t.Fatal("published failed capture")
	}
	must(t, os.Remove(d+"/alias"))
	var group sync.WaitGroup
	ids := make(chan string, 8)
	for i := 0; i < 8; i++ {
		group.Add(1)
		go func() { defer group.Done(); ids <- invoke(true, "snapshot", d, store).Snapshot }()
	}
	group.Wait()
	close(ids)
	id := <-ids
	for v := range ids {
		if v != id {
			t.Fatal("concurrent publication mismatch")
		}
	}
	entries, e = os.ReadDir(store)
	must(t, e)
	if len(entries) != 1 {
		t.Fatal("expected one snapshot")
	}
	obj := store + "/" + id + ".ils"
	st, e := os.Stat(obj)
	must(t, e)
	if st.Mode().Perm() != 0400 {
		t.Fatal(st.Mode())
	}
	content, e := os.ReadFile(obj)
	must(t, e)
	if fmt.Sprintf("%x", sha256.Sum256(content)) != id {
		t.Fatal("hash mismatch")
	}
	if r := invoke(true, "verify", store, id); r.Count != 5 || r.Size != len(content) {
		t.Fatal(r)
	}
	if r := invoke(true, "snap-list", store, id); r.Entries == nil || len(*r.Entries) != 3 || !(*r.Entries)[1].Executable {
		t.Fatal(r)
	}
	if r := invoke(true, "snap-list", store, id, ".claude/empty"); r.Entries == nil || len(*r.Entries) != 0 {
		t.Fatal("lost empty directory")
	}
	for _, p := range []string{"binary", ".claude", "../empty", "missing", "/empty"} {
		invoke(false, "snap-read", store, id, p)
	}
	invoke(false, "snap-list", store, id, "empty")
	invoke(false, "verify", store, "../"+id)
	invoke(false, "verify", store, strings.ToUpper(id))
	invoke(false, "verify", store, strings.Repeat("0", 64))
	must(t, os.Chmod(d+"/binary", 0600))
	if invoke(true, "snapshot", d, store).Snapshot == id {
		t.Fatal("mode change missed")
	}
	must(t, os.Chmod(d+"/binary", 0700))
	must(t, os.WriteFile(d+"/.claude/settings.json", []byte("new"), 0600))
	if invoke(true, "snapshot", d, store).Snapshot == id {
		t.Fatal("edit missed")
	}
	must(t, os.RemoveAll(d+"/.claude"))
	if r := invoke(true, "snap-read", store, id, ".claude/settings.json"); r.Text == nil || *r.Text != "old\n\x1b[2J😀" {
		t.Fatal("live content leaked")
	}
	must(t, os.Chmod(obj, 0600))
	invoke(false, "verify", store, id)
	for _, bad := range [][]byte{content[:len(content)-1], append(bytes.Clone(content), 1), bytes.Repeat([]byte{0}, len(content)), packed()} {
		must(t, os.Chmod(obj, 0600))
		must(t, os.WriteFile(obj, bad, 0400))
		must(t, os.Chmod(obj, 0400))
		invoke(false, "verify", store, id)
		invoke(false, "snap-read", store, id, "empty")
	}
	must(t, os.MkdirAll(d+"/.claude/empty", 0700))
	must(t, os.WriteFile(d+"/.claude/settings.json", []byte("old\n\x1b[2J😀"), 0600))
	invoke(false, "snapshot", d, store)
	saved, e := os.ReadFile(obj)
	must(t, e)
	if !bytes.Equal(saved, packed()) {
		t.Fatal("clobbered existing object")
	}
	must(t, os.Remove(obj))
	must(t, os.Symlink("/dev/null", obj))
	invoke(false, "verify", store, id)
	must(t, os.Remove(obj))
	must(t, os.WriteFile(obj, content, 0400))
	must(t, os.Link(obj, obj+".copy"))
	invoke(false, "verify", store, id)
	malformed := packed(record{"../escape", 'f', nil})
	key := digest(malformed)
	must(t, os.WriteFile(store+"/"+key+".ils", malformed, 0400))
	invoke(false, "verify", store, key)
}

func TestBetweenScans(t *testing.T) {
	d, root := fixture(t)
	file := d + "/README"
	must(t, os.WriteFile(file, []byte("old"), 0600))
	b, e := capture(root)
	must(t, e)
	must(t, confirmCapture(root, b))
	must(t, os.WriteFile(file, []byte("new"), 0600))
	if e = confirmCapture(root, b); e == nil {
		t.Fatal("between-scan edit missed")
	}
	must(t, os.Remove(file))
	if e = confirmCapture(root, b); e == nil {
		t.Fatal("between-scan deletion missed")
	}
	must(t, os.Symlink("/dev/null", file))
	if e = confirmCapture(root, b); e == nil {
		t.Fatal("between-scan swap missed")
	}
}

func TestVerifiedHandoff(t *testing.T) {
	d, root := fixture(t)
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0700))
	store, e := privateStore(dir)
	must(t, e)
	defer unix.Close(store)
	tmp, e := unix.Openat(store, ".", unix.O_TMPFILE|unix.O_RDWR, 0400)
	must(t, e)
	defer unix.Close(tmp)
	mem, e := createMemory()
	must(t, e)
	defer unix.Close(mem)
	must(t, os.WriteFile(d+"/doc", []byte("original"), 0600))
	created, e := handleSnapshot(root, store, tmp, mem, "", []string{"snapshot", d, dir})
	must(t, e)
	id := created.Snapshot
	b, e := loadObject(store, id)
	must(t, e)
	second, e := createMemory()
	must(t, e)
	defer unix.Close(second)
	frozen, e := seal(second, b)
	must(t, e)
	defer unix.Munmap(frozen)
	if digest(frozen) != id {
		t.Fatal("digest mismatch")
	}
	records, e := parseArchive(frozen)
	must(t, e)
	// Replace both live and stored content after validation.
	must(t, os.WriteFile(d+"/doc", []byte("replacement"), 0600))
	obj := dir + "/" + id + ".ils"
	must(t, os.Remove(obj))
	must(t, os.WriteFile(obj, packed(), 0400))
	r, e := view(records, "snap-read", "doc")
	must(t, e)
	if *r.Text != "original" {
		t.Fatal("view reopened mutable path")
	}
	third, e := createMemory()
	must(t, e)
	defer unix.Close(third)
	if _, e = handleSnapshot(-1, store, -1, third, id, []string{"verify", dir, id}); e == nil {
		t.Fatal("replacement accepted")
	}
}
