// Copyright 2026 Protocol-X.
package main

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSwapsDisabled(t *testing.T) {
	root := t.TempDir()
	if swapsDisabled(root) {
		t.Fatal("a missing swaps file outside procfs was accepted")
	}
	header := "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
	for text, want := range map[string]bool{
		header: true,
		header + "/swapfile\tfile\t1024\t0\t-2\n": false,
		"not procfs\n": false,
	} {
		if err := os.WriteFile(filepath.Join(root, "swaps"), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		if swapsDisabled(root) != want {
			t.Fatalf("unexpected no-swap result for %q", text)
		}
	}
}

func TestSignerIMAEvent(t *testing.T) {
	digest := hash([]byte("signer test input"))
	valid := "10 " + imaDigest(digest) + " ima-ng sha256:" + digest + " /signer"
	if confirmSignerEvent(strings.NewReader(valid+"\n"), digest) != nil {
		t.Fatal("expected exact event")
	}
	for _, line := range []string{
		"", strings.Replace(valid, "10 ", "11 ", 1), strings.Replace(valid, "/signer", "/init", 1),
		strings.Replace(valid, "ima-ng", "ima", 1), strings.Replace(valid, "sha256:", "sha1:", 1),
		strings.Replace(valid, imaDigest(digest), hash(nil), 1), valid + " extra",
	} {
		if confirmSignerEvent(strings.NewReader(line+"\n"), digest) == nil {
			t.Fatal("accepted mismatched event")
		}
	}
}

func TestSignerPCRExtend(t *testing.T) {
	previous := make([]byte, 32)
	signer := hash([]byte("binary"))
	want := sha256.Sum256(append(make([]byte, 32), unhex(imaDigest(signer))...))
	if !matchesSignerExtend(previous, want[:], signer) {
		t.Fatal("valid extension refused")
	}
	if matchesSignerExtend(previous, previous, signer) || matchesSignerExtend(previous, want[:], hash(nil)) {
		t.Fatal("unrelated PCR accepted")
	}
}
