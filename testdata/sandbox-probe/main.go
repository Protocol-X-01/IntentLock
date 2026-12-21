// Copyright 2026 Protocol-X. See LICENSE.
// Synthetic acceptance probe only. Never ship as an analyzer.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"time"
)

func check(ok bool, label string) {
	if !ok {
		fmt.Print("failed ", label)
		os.Exit(0)
	}
}

func main() {
	mode, e := os.ReadFile("mode")
	check(e == nil, "mode")
	switch string(mode) {
	case "slow":
		fmt.Print("partial")
		time.Sleep(20 * time.Second)
		return
	case "fail":
		fmt.Print("partial")
		fmt.Fprint(os.Stderr, "SECRET")
		os.Exit(7)
	case "noise":
		os.Stdout.Write(bytes.Repeat([]byte{'a'}, (1<<20)+1))
		return
	case "binary":
		os.Stdout.Write([]byte{255})
		return
	case "nul":
		fmt.Print("a\x00")
		return
	case "text":
		fmt.Print("\x1b\u202e\n")
		return
	}
	check(os.Getpid() == 1, "pid")
	check(os.Getenv("HOME") == "/tmp" && os.Getenv("SENTINEL") == "", "env")
	for _, p := range []string{"/proc", "/dev", "/etc", "/sys", "/home", "/run", "/tmp/stale", "/workspace/other"} {
		_, e := os.Stat(p)
		check(errors.Is(e, os.ErrNotExist), p)
	}
	for i := 3; i < 512; i++ {
		var st unix.Stat_t
		if unix.Fstat(i, &st) == nil {
			check(st.Mode&unix.S_IFMT == 0, fmt.Sprint("fd ", i, " mode ", st.Mode))
		}
	}
	for _, p := range []string{"mode", "/workspace/new", "/new", "/analyzer"} {
		check(os.WriteFile(p, mode, 0600) != nil, p)
	}
	st, e := os.Stat("mode")
	check(e == nil && st.Mode().Perm() == 0400, "mode bits")
	for _, family := range []int{unix.AF_INET, unix.AF_INET6, unix.AF_UNIX, unix.AF_NETLINK, unix.AF_PACKET} {
		for _, kind := range []int{unix.SOCK_STREAM, unix.SOCK_DGRAM} {
			_, e := unix.Socket(family, kind, 0)
			check(e == unix.EPERM, "socket")
		}
	}
	check(unix.Connect(-1, &unix.SockaddrInet4{}) == unix.EPERM, "connect")
	check(unix.Unshare(unix.CLONE_NEWUSER) == unix.EPERM, "unshare")
	_, e = unix.Mmap(-1, 0, 4096, unix.PROT_EXEC|unix.PROT_READ, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	check(e == unix.EPERM, "exec map")
	check(errors.Is(os.WriteFile("/tmp/exe", mode, 0700), unix.EPERM), "executable")
	check(os.WriteFile("/tmp/stale", mode, 0600) == nil, "scratch")
	b, e := os.ReadFile("/tmp/stale")
	check(e == nil && bytes.Equal(b, mode), "scratch read")
	check(errors.Is(os.WriteFile("/tmp/full", make([]byte, 9<<20), 0600), unix.ENOSPC), "capacity")
	fmt.Print("isolated")
}
