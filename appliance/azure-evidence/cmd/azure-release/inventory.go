// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"crypto/ed25519"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"intentlock/azure-evidence/provision"
)

func saveInventory(path string, capture provision.InventoryCapture) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("capture output requires an absolute canonical path")
	}
	raw, err := json.Marshal(capture)
	if err != nil || len(raw) >= provision.InventoryLimit {
		return errors.New("inventory output exceeds the capture limit")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func verifyInventory(args []string) error {
	flags := flag.NewFlagSet("verify-inventory", flag.ContinueOnError)
	profile := flags.String("enrollment", "", "independently reviewed inventory profile JSON")
	approval := flags.String("approval", "", "signed inventory approval JSON")
	reviewer := flags.String("reviewer", "", "raw 32-byte reviewer public key")
	capture := flags.String("capture", "", "private relying-party capture JSON")
	certificate := flags.String("vcek", "", "candidate AMD VCEK certificate")
	crl := flags.String("crl", "", "independently refreshed AMD CRL in DER format")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("expected named options")
	}
	paths := []string{*profile, *approval, *reviewer, *capture, *certificate, *crl}
	limits := []int64{8192, 4096, ed25519.PublicKeySize, provision.InventoryLimit, 16 << 10, 1 << 20}
	raw := make([][]byte, len(paths))
	for index, path := range paths {
		file, err := readRegular(path, limits[index], index == 3)
		if err != nil {
			return err
		}
		raw[index] = file
	}
	var a provision.Approval
	if err := json.Unmarshal(raw[1], &a, json.RejectUnknownMembers(true)); err != nil {
		return err
	}
	var c provision.InventoryCapture
	if err := json.Unmarshal(raw[3], &c, json.RejectUnknownMembers(true)); err != nil {
		return err
	}
	verified, err := provision.AuthenticateInventory(c, a, ed25519.PublicKey(raw[2]), raw[0], raw[4], raw[5], time.Now())
	if err != nil {
		return err
	}
	out, err := json.Marshal(verified)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stdout, string(out))
	return err
}
