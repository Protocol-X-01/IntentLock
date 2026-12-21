// Copyright 2026 Protocol-X. See LICENSE.
// Package tpmfixture supplies disposable software TPMs for acceptance tests.
package tpmfixture

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func Open(t *testing.T) net.Conn {
	t.Helper()
	conn, _ := Start(t, t.TempDir())
	return conn
}

// Start runs an isolated simulator over a Unix socket. Calling the returned
// stop function releases the socket while retaining the disposable TPM state.
func Start(t *testing.T, dir string) (net.Conn, func()) {
	t.Helper()
	program := os.Getenv("IL_AZURE_SWTPM")
	if program == "" {
		t.Skip("set IL_AZURE_SWTPM to a pinned swtpm executable")
	}
	socket := filepath.Join(t.TempDir(), "tpm")
	process := exec.Command(program, "socket", "--tpm2", "--terminate", "--tpmstate", "dir="+dir,
		"--server", "type=unixio,path="+socket, "--flags", "not-need-init,startup-clear")
	process.Stderr = os.Stderr
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- process.Wait() }()
	var conn net.Conn
	stop := sync.OnceFunc(func() {
		if conn != nil {
			conn.Close()
		} else {
			_ = process.Process.Signal(syscall.SIGTERM)
		}
		select {
		case err := <-done:
			if err != nil && conn != nil {
				t.Errorf("software TPM exited: %v", err)
			}
		case <-time.After(3 * time.Second):
			_ = process.Process.Kill()
			<-done
			t.Error("software TPM did not shut down gracefully")
		}
	})
	t.Cleanup(stop)
	until := time.Now().Add(3 * time.Second)
	for time.Now().Before(until) {
		var err error
		conn, err = net.DialTimeout("unix", socket, 20*time.Millisecond)
		if err == nil {
			if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
				t.Fatal(err)
			}
			return conn, stop
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("software TPM socket did not start")
	return nil, nil
}
