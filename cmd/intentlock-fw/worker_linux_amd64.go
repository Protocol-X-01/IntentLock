// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"intentlock/internal/restrict"
)

func sealedFile(data []byte) (*os.File, error) {
	n, e := unix.MemfdCreate("intentlock-transfer", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(n), "transfer")
	if _, e = f.Write(data); e == nil {
		_, e = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL)
	}
	if e == nil {
		_, e = f.Seek(0, io.SeekStart)
	}
	if e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}

type limitedOutput struct{ bytes.Buffer }

func (b *limitedOutput) Write(p []byte) (int, error) {
	if len(p) > maxBody-b.Len() {
		return 0, errors.New("output_limit")
	}
	return b.Buffer.Write(p)
}

// Hide bytes.Buffer.ReadFrom so that os/exec must use the bounded Write method.
type onlyWrite struct{ io.Writer }

func worker(ctx context.Context, exe, input []byte) ([]byte, error) {
	var program bytes.Buffer
	if err := binary.Write(&program, binary.LittleEndian, restrict.Worker()); err != nil {
		return nil, errors.New("filter_failed")
	}
	file, e := sealedFile(exe)
	if e != nil {
		return nil, errors.New("worker_stage_failed")
	}
	defer file.Close()
	filter, e := sealedFile(program.Bytes())
	if e != nil {
		return nil, errors.New("filter_stage_failed")
	}
	defer filter.Close()
	cmd := exec.CommandContext(ctx, "/usr/bin/bwrap", "--unshare-user", "--unshare-pid", "--as-pid-1", "--unshare-ipc", "--unshare-net", "--unshare-uts", "--unshare-cgroup-try", "--disable-userns", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv", "--perms", "0500", "--ro-bind-data", "3", "/worker", "--remount-ro", "/", "--seccomp", "4", "--", "/worker")
	cmd.Dir = "/"
	cmd.ExtraFiles = []*os.File{file, filter}
	cmd.Env = []string{"LANG=C"}
	cmd.Stdin = bytes.NewReader(input)
	var out limitedOutput
	cmd.Stdout = onlyWrite{&out}
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil || ctx.Err() != nil {
		return nil, errors.New("worker_failed")
	}
	if !utf8.Valid(out.Bytes()) || bytes.IndexByte(out.Bytes(), 0) >= 0 {
		return nil, errors.New("worker_output_denied")
	}
	return out.Bytes(), nil
}
