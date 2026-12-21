// Copyright 2026 Protocol-X. See LICENSE.
//go:build linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadCredentials(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "auth")
	write := func(raw []byte, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(f, raw, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(f, mode); err != nil {
			t.Fatal(err)
		}
	}
	raw := bytes.Repeat([]byte{1}, 101)
	raw[32], raw[64], raw[96] = 2, 3, 4
	write(raw, 0600)
	c, err := readCredentials(f)
	if err != nil || c.Witness[0] != 1 || c.Ledger[0] != 2 || c.AK[0] != 3 || len(c.Owner) != 5 || c.Owner[0] != 4 {
		t.Fatalf("unexpected credentials decoding: %v", err)
	}
	assertReject := func(path string) {
		t.Helper()
		if _, err := readCredentials(path); err == nil {
			t.Fatal("unsafe credential input accepted")
		}
	}
	write(raw, 0640)
	assertReject(f)
	write(raw[:95], 0600)
	assertReject(f)
	write(append(raw, make([]byte, 28)...), 0600)
	assertReject(f)
	write(raw, 0600)
	symlink := filepath.Join(dir, "symbolic")
	if err := os.Symlink(f, symlink); err != nil {
		t.Fatal(err)
	}
	assertReject(symlink)
	hardlink := filepath.Join(dir, "hard")
	if err := os.Link(f, hardlink); err != nil {
		t.Fatal(err)
	}
	assertReject(f)
	assertReject("auth")
	assertReject(dir)
}

func TestVerifyRefusesMalformedInput(t *testing.T) {
	pcr := strings.Repeat("11", 32)
	nonce := strings.Repeat("22", 32)
	spki := strings.Repeat("33", 32)
	qualified := "000b" + strings.Repeat("44", 32)
	args := []string{"verify", pcr, nonce, spki, qualified}
	for _, input := range []string{
		"{}", `{"Version":1,"Version":1}`, `{"Version":1,"Unknown":null}`,
		"{}{}", strings.Repeat(" ", 4097),
	} {
		var out bytes.Buffer
		if err := run(args, strings.NewReader(input), &out); err == nil || out.Len() != 0 {
			t.Fatal("malformed receipt accepted")
		}
	}
	for _, input := range []string{"ABC", strings.Repeat("AB", 32)} {
		var out bytes.Buffer
		if err := run([]string{"verify", pcr, input, spki, qualified}, strings.NewReader("{}"), &out); err == nil || out.Len() != 0 {
			t.Fatal("malformed challenge accepted")
		}
	}
}
