//go:build linux && (amd64 || arm64)

// Copyright 2026 Protocol-X. See LICENSE.
package restrict

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Worker returns a fresh filter for a static executable in an empty mount namespace.
// execve is needed for bubblewrap to enter the worker. It cannot fork processes.
func Worker() []unix.SockFilter { return program(-1, -1, -1, true) }

func program(mem, tmp, store int, worker bool) []unix.SockFilter {
	return buildFilter(mem, tmp, store, worker, false)
}

func buildFilter(mem, tmp, store int, worker, writable bool) []unix.SockFilter {
	const (
		load  = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		eq    = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		ret   = unix.BPF_RET | unix.BPF_K
		deny  = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
		allow = unix.SECCOMP_RET_ALLOW
	)
	var f []unix.SockFilter
	emit := func(code uint16, t, b uint8, k uint32) {
		f = append(f, unix.SockFilter{Code: code, Jt: t, Jf: b, K: k})
	}
	// seccomp_data on little-endian amd64 and arm64: nr, arch, IP, then six 64-bit args.
	emit(load, 0, 0, 4)
	emit(eq, 1, 0, nativeArch)
	emit(ret, 0, 0, unix.SECCOMP_RET_KILL_PROCESS)
	emit(load, 0, 0, 0)
	if writable {
		f = append(f, scratch()...)
	} else {
		// Only read-only or O_PATH opens, including when reopening pinned descriptors.
		emit(eq, 0, 4, unix.SYS_OPENAT)
		emit(load, 0, 0, 32)
		emit(unix.BPF_JMP|unix.BPF_JSET|unix.BPF_K, 0, 1, unix.O_ACCMODE|unix.O_CREAT|unix.O_TRUNC|unix.O_APPEND|unix.O_EXCL|(unix.O_TMPFILE&^unix.O_DIRECTORY))
		emit(ret, 0, 0, deny)
		emit(ret, 0, 0, allow)
	}
	// Runtime threads must share address space and descriptor table.
	emit(eq, 0, 5, unix.SYS_CLONE)
	emit(load, 0, 0, 16)
	emit(unix.BPF_ALU|unix.BPF_AND|unix.BPF_K, 0, 0, ^uint32(unix.CLONE_SETTLS))
	emit(eq, 0, 1, unix.CLONE_VM|unix.CLONE_FS|unix.CLONE_FILES|unix.CLONE_SIGHAND|unix.CLONE_SYSVSEM|unix.CLONE_THREAD)
	emit(ret, 0, 0, allow)
	emit(ret, 0, 0, deny)
	// Match the low word of a single integer syscall argument against a descriptor set.
	fdRule := func(call, offset uint32, fds ...int) {
		emit(eq, 0, uint8(len(fds)+3), call)
		emit(load, 0, 0, offset)
		for i, fd := range fds {
			emit(eq, uint8(len(fds)-i), 0, uint32(fd))
		}
		emit(ret, 0, 0, deny)
		emit(ret, 0, 0, allow)
	}
	writes := []int{1, 2}
	if mem >= 0 {
		writes = append(writes, mem)
	}
	if tmp >= 0 {
		writes = append(writes, tmp)
		fdRule(unix.SYS_FSYNC, 16, tmp, store)
		// linkat(tmp, "", store, digest, AT_EMPTY_PATH). Both descriptors
		// stay pinned for the lifetime of the operation.
		emit(eq, 0, 8, unix.SYS_LINKAT)
		emit(load, 0, 0, 16)
		emit(eq, 0, 5, uint32(tmp))
		emit(load, 0, 0, 32)
		emit(eq, 0, 3, uint32(store))
		emit(load, 0, 0, 48)
		emit(eq, 0, 1, unix.AT_EMPTY_PATH)
		emit(ret, 0, 0, allow)
		emit(ret, 0, 0, deny)
	}
	if !writable {
		fdRule(unix.SYS_WRITE, 16, writes...)
	}
	if worker {
		emit(eq, 0, 1, unix.SYS_EXECVE)
		emit(ret, 0, 0, allow)
	}
	for _, n := range append(platformCalls, []uint32{
		unix.SYS_READ, unix.SYS_CLOSE, unix.SYS_GETDENTS64, unix.SYS_FSTAT, unix.SYS_NEWFSTATAT, unix.SYS_STATX,
		unix.SYS_LSEEK, unix.SYS_FCNTL, unix.SYS_GETPID, unix.SYS_GETTID, unix.SYS_GETRANDOM,
		unix.SYS_MMAP, unix.SYS_MUNMAP, unix.SYS_MPROTECT, unix.SYS_MADVISE, unix.SYS_BRK,
		unix.SYS_FUTEX, unix.SYS_SCHED_YIELD, unix.SYS_SCHED_GETAFFINITY, unix.SYS_NANOSLEEP, unix.SYS_CLOCK_NANOSLEEP, unix.SYS_CLOCK_GETTIME,
		unix.SYS_RT_SIGACTION, unix.SYS_RT_SIGPROCMASK, unix.SYS_RT_SIGRETURN, unix.SYS_SIGALTSTACK, unix.SYS_TGKILL,
		unix.SYS_SET_TID_ADDRESS, unix.SYS_SET_ROBUST_LIST, unix.SYS_RSEQ,
		unix.SYS_EPOLL_PWAIT, unix.SYS_EPOLL_CTL, unix.SYS_EPOLL_CREATE1, unix.SYS_EVENTFD2,
		unix.SYS_EXIT, unix.SYS_EXIT_GROUP,
	}...) {
		emit(eq, 0, 1, n)
		emit(ret, 0, 0, allow)
	}
	emit(ret, 0, 0, deny)
	return f
}

// Install synchronizes the reader or snapshot policy across runtime threads.
func Install(mem, tmp, store int) error {
	f := program(mem, tmp, store, false)
	p := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	tid, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&p)))
	if errno != 0 {
		return errno
	}
	if tid != 0 {
		return fmt.Errorf("filter sync failed for thread %d", tid)
	}
	return nil
}
