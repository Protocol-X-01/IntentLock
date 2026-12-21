// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestConnectorRejectsNonPrivateEndpoint(t *testing.T) {
	for _, address := range []string{"localhost:443", "127.0.0.1:443", "198.51.100.3:443", "[::1]:443", "10.71.0.4:0", "10.71.0.4:7,exec=bad"} {
		if err := connect([]string{address}, strings.NewReader(""), io.Discard); err == nil {
			t.Fatalf("unexpected accepted endpoint %q", address)
		}
	}
}

func TestPrivateConnector(t *testing.T) {
	if os.Getenv("IL_TEST_PRIVATE_NETNS") != "1" {
		t.Skip("requires a private interface in a disposable network namespace")
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(10, 71, 0, 4)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := listener.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		conn, err := listener.AcceptTCP()
		if err == nil {
			defer conn.Close()
			err = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if err == nil {
				_, err = io.Copy(conn, conn)
			}
		}
		done <- err
	}()
	request := []byte{0x16, 0x03, 0x03, 0x00, 0xe1}
	var out bytes.Buffer
	if err := connect([]string{listener.Addr().String()}, bytes.NewReader(request), &out); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil || !bytes.Equal(request, out.Bytes()) {
		t.Fatalf("bidirectional private connector failed: %v", err)
	}
}
