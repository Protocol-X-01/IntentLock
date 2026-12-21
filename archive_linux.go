//go:build linux && (amd64 || arm64)

// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	magic      = "IntentLock\x00v1\x00"
	maxArchive = 32 << 20
	maxFile    = 8 << 20
	maxRecords = 16384
)

type record struct {
	name string
	tag  byte // d directory, f regular file, x executable mode bit
	data []byte
}

var badArchive = errors.New("invalid snapshot format")

func validName(s string) bool {
	return len(s) <= 4096 && s != "." && fs.ValidPath(s) && !strings.ContainsRune(s, 0) && strings.Count(s, "/") < 64
}

// The digest covers the version, record count and all framed records.
// No OS metadata such as inode numbers, ownership or timestamps enters the archive.
func capture(root int) ([]byte, error) {
	st, err := metadata(root)
	if err != nil {
		return nil, err
	}
	var records []record
	size := len(magic) + 4
	var visit func(int, string, unix.Statx_t) error
	visit = func(fd int, name string, before unix.Statx_t) error {
		f, e := reopen(fd)
		if e != nil {
			return e
		}
		defer f.Close()
		if name != "" {
			r := record{name: name, tag: 'd'}
			size += 7 + len(name)
			if size > maxArchive || len(records) >= maxRecords {
				return errors.New("snapshot budget exceeded")
			}
			if kind(before, st.Mnt_id) == "file" {
				r.tag = 'f'
				if before.Mode&0111 != 0 {
					r.tag = 'x'
				}
				if before.Size > maxFile || before.Size > uint64(maxArchive-size) {
					return errors.New("file or snapshot too large")
				}
				size += int(before.Size)
				r.data = make([]byte, int(before.Size))
				if _, e = io.ReadFull(f, r.data); e != nil {
					return e
				}
				var extra [1]byte
				if n, err := f.Read(extra[:]); n != 0 || err != io.EOF {
					return errors.New("unstable file size")
				}
			}
			records = append(records, r)
		}
		if before.Mode&unix.S_IFMT == unix.S_IFDIR {
			names, e := f.Readdirnames(maxEntries + 1)
			if e != nil && e != io.EOF {
				return e
			}
			if len(names) > maxEntries || len(names)+len(records) > maxRecords {
				return errors.New("too many entries")
			}
			sort.Strings(names)
			for i, part := range names {
				child := part
				if name != "" {
					child = name + "/" + part
				}
				if !validName(child) || (i > 0 && part == names[i-1]) {
					return errors.New("invalid or duplicate snapshot path")
				}
				next, err := pin(fd, part)
				if err != nil {
					return err
				}
				v, err := metadata(next)
				if err == nil {
					switch kind(v, st.Mnt_id) {
					case "file", "directory":
						err = visit(next, child, v)
					default:
						err = errors.New("snapshot refuses links, special files and nested mounts")
					}
				}
				unix.Close(next)
				if err != nil {
					return err
				}
			}
		}
		after, e := metadata(fd)
		if e != nil {
			return e
		}
		if before.Ctime != after.Ctime || before.Mtime != after.Mtime || before.Size != after.Size || before.Nlink != after.Nlink || before.Mode != after.Mode {
			return errors.New("workspace changed during capture")
		}
		return nil
	}
	if err = visit(root, "", st); err != nil {
		return nil, err
	}
	sort.Slice(records, func(i, j int) bool { return records[i].name < records[j].name })
	buf := make([]byte, 0, size)
	buf = append(buf, magic...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(records)))
	for _, r := range records {
		buf = append(buf, r.tag)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(r.name)))
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(r.data)))
		buf = append(buf, r.name...)
		buf = append(buf, r.data...)
	}
	return buf, nil
}

// Returned data slices borrow the sealed mapping. Never retain them after unmap.
func parseArchive(b []byte) ([]record, error) {
	if len(b) > maxArchive || len(b) < len(magic)+4 || string(b[:len(magic)]) != magic {
		return nil, badArchive
	}
	n := int(binary.BigEndian.Uint32(b[len(magic):]))
	b = b[len(magic)+4:]
	if n > maxRecords || n > len(b)/8 {
		return nil, badArchive
	}
	dirs := map[string]int{".": 0}
	records := make([]record, 0, n)
	last := ""
	for i := 0; i < n; i++ {
		if len(b) < 7 {
			return nil, badArchive
		}
		tag := b[0]
		l := int(binary.BigEndian.Uint16(b[1:]))
		size := int(binary.BigEndian.Uint32(b[3:]))
		b = b[7:]
		if l > 4096 || size > maxFile || l+size > len(b) {
			return nil, badArchive
		}
		name := string(b[:l])
		if !validName(name) || name <= last {
			return nil, badArchive
		}
		parent := path.Dir(name)
		count, ok := dirs[parent]
		if !ok || count >= maxEntries || len(path.Base(name)) > 255 {
			return nil, badArchive
		}
		dirs[parent]++
		switch tag {
		case 'd':
			if size != 0 {
				return nil, badArchive
			}
			dirs[name] = 0
		case 'x', 'f':
		default:
			return nil, badArchive
		}
		records = append(records, record{name, tag, b[l : l+size]})
		b = b[l+size:]
		last = name
	}
	if len(b) != 0 {
		return nil, badArchive
	}
	return records, nil
}

func view(records []record, action, name string) (report, error) {
	r := report{Trust: "untrusted", Path: name}
	if action == "verify" || action == "snapshot" {
		return r, nil
	}
	if name != "." && !validName(name) {
		return r, badArchive
	}
	found := name == "." && action == "snap-list"
	children := []entry{}
	for _, v := range records {
		if v.name == name {
			if action == "snap-read" && v.tag != 'd' {
				if len(v.data) > maxBytes || !utf8.Valid(v.data) || bytes.IndexByte(v.data, 0) >= 0 {
					return r, errors.New("preview requires UTF-8 text without NUL up to 64 KiB")
				}
				s := string(v.data)
				r.Text = &s
				return r, nil
			}
			found = v.tag == 'd' && action == "snap-list"
		}
		if action == "snap-list" && path.Dir(v.name) == name {
			k := "file"
			if v.tag == 'd' {
				k = "directory"
			}
			children = append(children, entry{path.Base(v.name), k, v.tag == 'x'})
		}
	}
	if !found {
		return r, errors.New("snapshot entry absent or wrong type")
	}
	r.Entries = &children
	return r, nil
}
