// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func openMonitorState(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open private monitor state: %w", err)
	}
	dir := os.NewFile(uintptr(fd), path)
	var info unix.Stat_t
	if unix.Fstat(fd, &info) != nil || info.Uid != uint32(os.Geteuid()) || info.Mode&0777 != 0700 {
		dir.Close()
		return nil, errors.New("monitor state requires an operator-owned directory with mode 0700")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		dir.Close()
		return nil, fmt.Errorf("lock monitor state: %w", err)
	}
	return dir, nil
}

func monitorFileExists(dir *os.File, name string) (bool, error) {
	var info unix.Stat_t
	err := unix.Fstatat(int(dir.Fd()), name, &info, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode&unix.S_IFMT != unix.S_IFREG || info.Uid != uint32(os.Geteuid()) ||
		info.Mode&0077 != 0 || info.Nlink != 1 {
		return false, errors.New("unexpected monitor state file")
	}
	return true, nil
}

func writeMonitorFile(dir *os.File, name string, data []byte) error {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return err
	}
	return file.Sync()
}

// Persist the intent before a cloud write. A crash at any point leaves an
// attempt that the next monitor will refuse to repeat without reconciliation.
func reserveRepair(dir *os.File, name string) error {
	if err := writeMonitorFile(dir, name, nil); err != nil {
		return err
	}
	return dir.Sync()
}

func publishMonitorProposal(dir *os.File, name string, payload []byte) error {
	temp := ".proposal-" + rand.Text()
	fd := int(dir.Fd())
	if err := writeMonitorFile(dir, temp, payload); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			_ = unix.Unlinkat(fd, temp, 0)
		}
		return err
	}
	defer unix.Unlinkat(fd, temp, 0)
	if err := unix.Renameat2(fd, temp, fd, name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return dir.Sync()
}
