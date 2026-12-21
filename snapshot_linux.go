//go:build linux && (amd64 || arm64)

// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func createMemory() (int, error) {
	return unix.MemfdCreate("intentlock", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
}

func writeAll(fd int, b []byte) error {
	for len(b) > 0 {
		n, e := unix.Write(fd, b)
		if e == unix.EINTR {
			continue
		}
		if e != nil {
			return e
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func seal(fd int, b []byte) ([]byte, error) {
	if len(b) == 0 || len(b) > maxArchive {
		return nil, badArchive
	}
	if err := writeAll(fd, b); err != nil {
		return nil, err
	}
	const seals = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, seals); err != nil {
		return nil, err
	}
	got, err := unix.FcntlInt(uintptr(fd), unix.F_GET_SEALS, 0)
	const required = seals | unix.F_SEAL_EXEC
	if err != nil || got&required != required {
		return nil, errors.New("missing snapshot seals")
	}
	st, err := metadata(fd)
	if err != nil || st.Size != uint64(len(b)) || st.Mode&0111 != 0 {
		return nil, errors.New("invalid sealed snapshot size or permissions")
	}
	return unix.Mmap(fd, 0, len(b), unix.PROT_READ, unix.MAP_SHARED)
}

func validID(id string) bool {
	if len(id) != 64 || strings.ToLower(id) != id {
		return false
	}
	_, e := hex.DecodeString(id)
	return e == nil
}

func loadObject(store int, id string) ([]byte, error) {
	if !validID(id) {
		return nil, errors.New("expected lowercase SHA-256 ID")
	}
	base, err := metadata(store)
	if err != nil {
		return nil, err
	}
	fd, err := resolve(store, id+".ils", base.Mnt_id, "file")
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	st, err := metadata(fd)
	if err != nil {
		return nil, err
	}
	if st.Uid != base.Uid || st.Mode&07777 != 0400 || st.Size > maxArchive || st.Size == 0 {
		return nil, errors.New("unsafe snapshot permissions, owner or size")
	}
	f, err := reopen(fd)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := make([]byte, int(st.Size))
	if _, err = io.ReadFull(f, b); err != nil {
		return nil, err
	}
	after, err := metadata(fd)
	if err != nil || after.Ctime != st.Ctime || after.Size != st.Size || after.Nlink != 1 {
		return nil, errors.New("snapshot changed on disk")
	}
	return b, nil
}

// The only writable disk handle is an unnamed inode in the operator's private store.
// Publish in one non-replacing operation. Never overwrite a conflicting object.
func publish(store, tmp int, id string, b []byte) error {
	if err := writeAll(tmp, b); err != nil {
		return err
	}
	if err := unix.Fsync(tmp); err != nil {
		return err
	}
	if err := unix.Linkat(tmp, "", store, id+".ils", unix.AT_EMPTY_PATH); err != nil && err != unix.EEXIST {
		return err
	}
	if err := unix.Fsync(store); err != nil {
		return err
	}
	saved, err := loadObject(store, id)
	if err != nil {
		return err
	}
	if !bytes.Equal(saved, b) {
		return errors.New("stored snapshot conflicts with captured bytes")
	}
	return nil
}

func privateStore(dir string) (int, error) {
	fd, err := openRoot(dir)
	if err != nil {
		return -1, err
	}
	defer unix.Close(fd)
	st, err := metadata(fd)
	if err != nil {
		return -1, err
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0700 {
		return -1, errors.New("store must be owned by current user with mode 0700")
	}
	return unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

func confirmCapture(root int, frozen []byte) error {
	second, err := capture(root)
	if err != nil {
		return err
	}
	if !bytes.Equal(frozen, second) {
		return errors.New("workspace changed between scans")
	}
	return nil
}

func snapshotCommand(args []string) (report, error) {
	var empty report
	action := args[0]
	if !(len(args) == 3 && action != "snap-read" || len(args) == 4 && (action == "snap-list" || action == "snap-read")) {
		return empty, errors.New("usage: snapshot ROOT STORE | verify STORE SHA256 | snap-list STORE SHA256 [DIR] | snap-read STORE SHA256 FILE")
	}
	dir, id := args[1], args[2]
	root, tmp := -1, -1
	var err error
	if action == "snapshot" {
		dir, id = args[2], ""
		root, err = openRoot(args[1])
		if err != nil {
			return empty, err
		}
		defer unix.Close(root)
		a, b := filepath.Clean(args[1])+"/", filepath.Clean(dir)+"/"
		if strings.HasPrefix(a, b) || strings.HasPrefix(b, a) {
			return empty, errors.New("workspace and store must be separate")
		}
	} else if !validID(id) {
		return empty, errors.New("expected lowercase SHA-256 ID")
	}
	store, err := privateStore(dir)
	if err != nil {
		return empty, err
	}
	defer unix.Close(store)
	if root >= 0 {
		tmp, err = unix.Openat(store, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0400)
		if err != nil {
			return empty, fmt.Errorf("private staging: %w", err)
		}
		defer unix.Close(tmp)
	}
	mem, err := createMemory()
	if err != nil {
		return empty, fmt.Errorf("snapshot memory: %w", err)
	}
	defer unix.Close(mem)
	runtime.LockOSThread()
	if err = restrict(mem, tmp, store); err != nil {
		return empty, fmt.Errorf("snapshot guard: %w", err)
	}
	return handleSnapshot(root, store, tmp, mem, id, args)
}

// This runs only after the CLI has installed the kernel policy.
func handleSnapshot(root, store, tmp, mem int, id string, args []string) (report, error) {
	var empty report
	action := args[0]
	var err error
	var data []byte
	if root >= 0 {
		data, err = capture(root)
	} else {
		data, err = loadObject(store, id)
	}
	if err != nil {
		return empty, err
	}
	frozen, err := seal(mem, data)
	if err != nil {
		return empty, fmt.Errorf("seal: %w", err)
	}
	defer unix.Munmap(frozen)
	got := digest(frozen)
	if root >= 0 {
		if err = confirmCapture(root, frozen); err != nil {
			return empty, err
		}
		id = got
	} else if got != id {
		return empty, errors.New("snapshot digest mismatch")
	}
	records, err := parseArchive(frozen)
	if err != nil {
		return empty, err
	}
	if root >= 0 {
		if err = publish(store, tmp, id, frozen); err != nil {
			return empty, fmt.Errorf("publish: %w", err)
		}
	}
	name := "."
	if len(args) == 4 {
		name = args[3]
	}
	r, err := view(records, action, name)
	if err != nil {
		return empty, err
	}
	r.Snapshot = id
	r.Count = len(records)
	r.Size = len(frozen)
	return r, nil
}

// importSnapshot is used by an operator after authenticating an archived handoff.
// The store publishes only a structurally valid archive matching the expected ID.
func importSnapshot(dir, id string, input io.Reader) (report, error) {
	var empty report
	if !validID(id) {
		return empty, errors.New("expected lowercase SHA-256 ID")
	}
	data, err := io.ReadAll(io.LimitReader(input, maxArchive+1))
	if err != nil || len(data) == 0 || len(data) > maxArchive || digest(data) != id {
		return empty, errors.New("snapshot import digest or size mismatch")
	}
	store, err := privateStore(dir)
	if err != nil {
		return empty, err
	}
	defer unix.Close(store)
	tmp, err := unix.Openat(store, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0400)
	if err != nil {
		return empty, err
	}
	defer unix.Close(tmp)
	mem, err := createMemory()
	if err != nil {
		return empty, err
	}
	defer unix.Close(mem)
	runtime.LockOSThread()
	if err = restrict(mem, tmp, store); err != nil {
		return empty, err
	}
	frozen, err := seal(mem, data)
	if err != nil {
		return empty, err
	}
	defer unix.Munmap(frozen)
	records, err := parseArchive(frozen)
	if err != nil {
		return empty, err
	}
	if err = publish(store, tmp, id, frozen); err != nil {
		return empty, err
	}
	return report{Snapshot: id, Count: len(records), Size: len(frozen), Trust: "untrusted", Path: "."}, nil
}
