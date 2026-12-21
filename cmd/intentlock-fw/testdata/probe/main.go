// Copyright 2026 Protocol-X. See LICENSE.
// A static, local-only isolation probe. Never attempts to send packets.
package main

import (
	"encoding/json"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
)

func main() {
	var envelope struct{ Trust, Text string }
	if json.NewDecoder(os.Stdin).Decode(&envelope) != nil || envelope.Trust != "untrusted" {
		os.Exit(10)
	}
	for _, pair := range [][2]int{
		{unix.AF_INET, unix.SOCK_STREAM}, {unix.AF_INET, unix.SOCK_DGRAM},
		{unix.AF_INET6, unix.SOCK_STREAM}, {unix.AF_INET6, unix.SOCK_DGRAM},
		{unix.AF_UNIX, unix.SOCK_STREAM}, {unix.AF_PACKET, unix.SOCK_RAW}, {unix.AF_NETLINK, unix.SOCK_RAW},
	} {
		if _, e := unix.Socket(pair[0], pair[1], 0); e != unix.EPERM {
			os.Exit(11)
		}
	}
	if unix.Connect(0, &unix.SockaddrInet4{Port: 53}) != unix.EPERM {
		os.Exit(12)
	}
	if _, e := unix.Open("/write", unix.O_WRONLY|unix.O_CREAT, 0600); e != unix.EPERM {
		os.Exit(13)
	}
	if len(os.Environ()) != 1 || os.Getenv("PWD") != "/" {
		os.Exit(14)
	}
	for _, p := range []string{"/etc/resolv.conf", "/proc/self", "/home", "/run", "/dev"} {
		if _, e := os.Stat(p); !os.IsNotExist(e) {
			os.Exit(15)
		}
	}
	if envelope.Text == "slow" {
		for {
		}
	}
	if envelope.Text == "overflow" {
		os.Stdout.Write(make([]byte, (1<<20)+1))
		return
	}
	fmt.Printf("isolated:%d", len(envelope.Text))
}
