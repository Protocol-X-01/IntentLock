// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"encoding/json/v2"
	"os"
	"path/filepath"
	"testing"

	"intentlock/azure-evidence/provision"
)

func TestSaveInventoryUsesPrivateExclusiveOutput(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "capture.json")
	want := provision.InventoryCapture{ApprovalSHA256: "local test", CollectedAt: 10}
	if err := saveInventory(target, want); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(target)
	if err != nil || stat.Mode().Perm() != 0600 {
		t.Fatal("capture file is not private")
	}
	if err := saveInventory(target, provision.InventoryCapture{}); err == nil {
		t.Fatal("overwrote a previous capture")
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := saveInventory(link, provision.InventoryCapture{}); err == nil {
		t.Fatal("followed a symlink at capture output")
	}
	raw, err := readRegular(target, provision.InventoryLimit, true)
	var got provision.InventoryCapture
	if err != nil || json.Unmarshal(raw, &got, json.RejectUnknownMembers(true)) != nil ||
		got.ApprovalSHA256 != want.ApprovalSHA256 || got.CollectedAt != want.CollectedAt {
		t.Fatal("capture was not preserved")
	}
}
