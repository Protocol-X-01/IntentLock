// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"
)

func connect(args []string, in io.Reader, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: azure-connect private-ipv4:port")
	}
	endpoint, err := netip.ParseAddrPort(args[0])
	if err != nil || !endpoint.Addr().Is4() || !endpoint.Addr().IsPrivate() || endpoint.Port() == 0 {
		return errors.New("expected a private IPv4 endpoint and nonzero port")
	}
	socket, err := net.DialTimeout("tcp4", endpoint.String(), 3*time.Second)
	if err != nil {
		return err
	}
	defer socket.Close()
	if err := socket.SetDeadline(time.Now().Add(23 * time.Second)); err != nil {
		return err
	}
	tcp := socket.(*net.TCPConn)
	go func() {
		if _, err := io.Copy(tcp, in); err != nil {
			_ = tcp.Close()
		} else {
			_ = tcp.CloseWrite()
		}
	}()
	_, err = io.Copy(out, tcp)
	return err
}

func main() {
	if err := connect(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "Private Azure witness connection refused:", err)
		os.Exit(1)
	}
}
