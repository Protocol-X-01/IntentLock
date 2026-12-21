//go:build linux && (amd64 || arm64)

// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const maxEntries = 4096
const maxBytes = 65536

type entry struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Executable bool   `json:"executable,omitempty"`
}

type report struct {
	Snapshot string   `json:"sha256,omitempty"`
	Count    int      `json:"records,omitempty"`
	Size     int      `json:"archive_bytes,omitempty"`
	Trust    string   `json:"trust"`
	Path     string   `json:"path"`
	Entries  *[]entry `json:"entries,omitempty"`
	Text     *string  `json:"text,omitempty"`
}

func metadata(fd int) (unix.Statx_t, error) {
	var st unix.Statx_t
	const mask = unix.STATX_BASIC_STATS | unix.STATX_MNT_ID
	err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, mask, &st)
	if err == nil && st.Mask&mask != mask {
		return st, errors.New("missing filesystem metadata")
	}
	return st, err
}

func kind(st unix.Statx_t, mount uint64) string {
	if st.Mnt_id != mount {
		return "mount"
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		return "directory"
	case unix.S_IFLNK:
		return "symlink"
	case unix.S_IFREG:
		if st.Nlink != 1 {
			return "linked"
		}
		return "file"
	default:
		return "special"
	}
}

// Callers hold parent throughout lookup. O_PATH never activates a FIFO or device.
func pin(parent int, name string) (int, error) {
	return unix.Openat(parent, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
}

func resolve(parent int, path string, mount uint64, want string) (int, error) {
	if !fs.ValidPath(path) || len(path) > 4096 || strings.Count(path, "/") >= 64 {
		return -1, errors.New("invalid relative path")
	}
	parts := strings.Split(path, "/")
	fd := -1
	for i, name := range parts {
		next, err := pin(parent, name)
		if fd >= 0 {
			unix.Close(fd)
		}
		if err != nil {
			return -1, err
		}
		fd = next
		st, err := metadata(fd)
		target := "directory"
		if i == len(parts)-1 {
			target = want
		}
		if err != nil || kind(st, mount) != target {
			unix.Close(fd)
			return -1, errors.New("unsafe or unexpected file type")
		}
		parent = fd
	}
	return fd, nil
}

func inventory(f *os.File, mount uint64) ([]entry, error) {
	names, err := f.Readdirnames(maxEntries + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(names) > maxEntries {
		return nil, errors.New("directory exceeds 4096 entries")
	}
	sort.Strings(names)
	out := make([]entry, 0, len(names))
	for _, name := range names {
		if !utf8.ValidString(name) {
			return nil, errors.New("non-UTF-8 entry name")
		}
		fd, err := pin(int(f.Fd()), name)
		if err != nil {
			return nil, err
		}
		st, err := metadata(fd)
		unix.Close(fd)
		if err != nil {
			return nil, err
		}
		k := kind(st, mount)
		out = append(out, entry{name, k, k == "file" && st.Mode&0111 != 0})
	}
	return out, nil
}

func preview(f *os.File, mount uint64) (string, error) {
	before, err := metadata(int(f.Fd()))
	if err != nil || kind(before, mount) != "file" || before.Size > maxBytes {
		return "", errors.New("unsafe or oversized file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", err
	}
	after, err := metadata(int(f.Fd()))
	if err != nil || after.Ctime != before.Ctime || after.Mtime != before.Mtime || after.Nlink != 1 || uint64(len(b)) != before.Size || after.Size != before.Size {
		return "", errors.New("file changed during inspection")
	}
	if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		return "", errors.New("expected UTF-8 text without NUL")
	}
	return string(b), nil
}

// Reopen the pinned object via trusted procfs, never its mutable workspace name.
func reopen(fd int) (*os.File, error) {
	n, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", fd), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(n), "pinned"), nil
}

func inspect(root int, action, path string) (report, error) {
	r := report{Trust: "untrusted", Path: path}
	st, err := metadata(root)
	if err != nil {
		return r, err
	}
	want := "directory"
	if action == "read" {
		want = "file"
	} else if action != "list" {
		return r, errors.New("unknown operation")
	}
	fd, err := resolve(root, path, st.Mnt_id, want)
	if err != nil {
		return r, err
	}
	defer unix.Close(fd)
	f, err := reopen(fd)
	if err != nil {
		return r, err
	}
	defer f.Close()
	if action == "read" {
		v, e := preview(f, st.Mnt_id)
		r.Text = &v
		return r, e
	}
	v, e := inventory(f, st.Mnt_id)
	r.Entries = &v
	return r, e
}

// Keep terminal controls, bidirectional text and invisible characters escaped.
func encode(r any) ([]byte, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	for _, c := range string(b) {
		switch {
		case c < 127:
			out.WriteByte(byte(c))
		case c <= 65535:
			fmt.Fprintf(&out, "\\u%04x", c)
		default:
			c -= 65536
			fmt.Fprintf(&out, "\\u%04x\\u%04x", 0xd800+c/1024, 0xdc00+c%1024)
		}
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

// The operator chooses the root. Do not silently normalize away parent references.
func openRoot(path string) (int, error) {
	path = strings.TrimRight(path, "/")
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !utf8.ValidString(path) {
		return -1, errors.New("expected canonical absolute workspace below /")
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return -1, fmt.Errorf("open root: %w", err)
	}
	var info unix.Statfs_t
	if err = unix.Fstatfs(fd, &info); err != nil {
		unix.Close(fd)
		return -1, err
	}
	switch info.Type {
	case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.TMPFS_MAGIC, unix.F2FS_SUPER_MAGIC, unix.OVERLAYFS_SUPER_MAGIC:
		return fd, nil
	default:
		unix.Close(fd)
		return -1, errors.New("unsupported workspace filesystem")
	}
}

func run(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "sandbox", "sandbox-scoped", "evaluate", "evaluate-scoped":
			return sandboxCLI(args)
		case "snapshot-import":
			if len(args) != 3 {
				return errors.New("usage: intentlock snapshot-import STORE SNAPSHOT_SHA256 < archive")
			}
			r, err := importSnapshot(args[1], args[2], os.Stdin)
			if err != nil {
				return err
			}
			return output(r)
		case "snapshot", "verify", "snap-list", "snap-read":
			r, err := snapshotCommand(args)
			if err != nil {
				return err
			}
			return output(r)
		}
	}
	if len(args) < 2 || len(args) > 3 || (args[0] != "list" && args[0] != "read") || (args[0] == "read" && len(args) != 3) || !strings.HasPrefix(args[1], "/") {
		return errors.New("usage: intentlock list /absolute/root [relative-directory] | intentlock read /absolute/root relative-file | snapshot ROOT STORE | verify STORE SHA256 | snap-list STORE SHA256 [DIR] | snap-read STORE SHA256 FILE")
	}
	path := "."
	if len(args) == 3 {
		path = args[2]
	}
	root, err := openRoot(args[1])
	if err != nil {
		return err
	}
	defer unix.Close(root)
	runtime.LockOSThread()
	if err = guard(); err != nil {
		return fmt.Errorf("kernel restrictions unavailable: %w", err)
	}
	r, err := inspect(root, args[0], path)
	if err != nil {
		return err
	}
	return output(r)
}

func output(r report) error {
	b, err := encode(r)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(b)
	return err
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "intentlock:", err)
		os.Exit(1)
	}
}
