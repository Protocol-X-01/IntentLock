// Copyright 2026 Protocol-X. See LICENSE.
package provision

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// ReceiptStore is a private persistent directory on the provisioner. Keep it
// open for the complete release operation and close it after all callers end.
type ReceiptStore struct{ directory *os.File }

func OpenReceiptStore(path string) (*ReceiptStore, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("receipt directory must be absolute")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil || info.Mode&0077 != 0 || info.Uid != uint32(os.Geteuid()) {
		f.Close()
		return nil, errors.New("receipt directory must be private and provisioner-owned")
	}
	return &ReceiptStore{directory: f}, nil
}

func (s *ReceiptStore) Close() error { return s.directory.Close() }

func (s *ReceiptStore) consume(id [32]byte) error {
	if s == nil || s.directory == nil {
		return errors.New("missing persistent receipt store")
	}
	name := hex.EncodeToString(id[:]) + ".used"
	fd, err := unix.Openat(int(s.directory.Fd()), name,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return fmt.Errorf("cannot consume release approval: %w", err)
	}
	receipt := os.NewFile(uintptr(fd), name)
	defer receipt.Close()
	if err := receipt.Sync(); err != nil {
		return err
	}
	return s.directory.Sync()
}
