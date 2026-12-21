//go:build linux && (amd64 || arm64)

// Copyright 2026 Protocol-X. See LICENSE.
package restrict

import "golang.org/x/sys/unix"

// Sandbox permits file writes only inside a separately mounted, bounded
// tmpfs. The root and input mounts must be read-only before exec. No syscall
// can add executable mode bits, create links, change mounts or open sockets.
func Sandbox() []unix.SockFilter {
	return buildFilter(-1, -1, -1, true, true)
}

func scratch() []unix.SockFilter {
	const (
		eq    = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		set   = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
		load  = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		ret   = unix.BPF_RET | unix.BPF_K
		allow = unix.SECCOMP_RET_ALLOW
		deny  = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	)
	// openat(dirfd, name, flags, mode). Allow existing files or a new
	// non-executable file. Anonymous temporary inodes are unnecessary.
	f := []unix.SockFilter{
		{Code: eq, K: unix.SYS_OPENAT, Jf: 7},
		{Code: load, K: 32},
		{Code: set, K: unix.O_TMPFILE &^ unix.O_DIRECTORY, Jt: 3},
		{Code: set, K: unix.O_CREAT, Jf: 3},
		{Code: load, K: 40},
		{Code: set, K: 07111, Jf: 1},
		{Code: ret, K: deny},
		{Code: ret, K: allow},
	}
	// Not openat: skip both return instructions without loading an argument.
	// No O_CREAT: mode argument is ignored by Linux.
	// Static workers need no executable mappings after the initial exec.
	for _, n := range []uint32{unix.SYS_MMAP, unix.SYS_MPROTECT} {
		f = append(f, unix.SockFilter{Code: eq, K: n, Jf: 4}, unix.SockFilter{Code: load, K: 32}, unix.SockFilter{Code: set, K: unix.PROT_EXEC, Jf: 1}, unix.SockFilter{Code: ret, K: deny}, unix.SockFilter{Code: ret, K: allow})
	}
	for _, n := range []uint32{unix.SYS_WRITE, unix.SYS_MKDIRAT, unix.SYS_UNLINKAT, unix.SYS_FSYNC, unix.SYS_FTRUNCATE} {
		f = append(f, unix.SockFilter{Code: eq, K: n, Jf: 1}, unix.SockFilter{Code: ret, K: allow})
	}
	return f
}
