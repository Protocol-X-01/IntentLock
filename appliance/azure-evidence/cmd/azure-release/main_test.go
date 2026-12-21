// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadRegularRejectsUntrustedSecretFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "bundle")
	if err := os.WriteFile(file, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if b, err := readRegular(file, 7, true); err != nil || string(b) != "fixture" {
		t.Fatalf("private file failed: %v", err)
	}
	if _, err := readRegular(file, 6, true); err == nil {
		t.Fatal("oversize file accepted")
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegular(file, 7, true); err == nil {
		t.Fatal("public file accepted for secrets")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegular(link, 7, false); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestServeRejectsNonPrivateEndpoints(t *testing.T) {
	for _, address := range []string{"0.0.0.0:4443", "8.8.8.8:4443", "[::]:4443", "127.0.0.1:0"} {
		if err := serve([]string{"-listen", address}); err == nil || !strings.Contains(err.Error(), "explicit private or loopback") {
			t.Fatalf("%s was not rejected prior to file and socket access: %v", address, err)
		}
	}
}
