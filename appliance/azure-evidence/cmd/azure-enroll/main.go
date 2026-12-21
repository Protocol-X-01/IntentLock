// Copyright 2026 Protocol-X. See LICENSE.
//go:build linux

package main

import (
	"encoding/hex"
	stdjson "encoding/json"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"intentlock/azure-evidence/enrollment"
)

const usage = "usage: azure-enroll {create|check} pcr-composite-hex nonce-hex private-credentials | azure-enroll verify pcr-composite-hex nonce-hex ak-spki-hex ak-qualified-hex < receipt.json"

func hexField(s string, size int) ([]byte, error) {
	if len(s) != size*2 {
		return nil, errors.New("incorrect hex field length")
	}
	v, err := hex.DecodeString(s)
	if err != nil || hex.EncodeToString(v) != s {
		return nil, errors.New("expected canonical lowercase hex")
	}
	return v, nil
}

func readCredentials(path string) (enrollment.Credentials, error) {
	var c enrollment.Credentials
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return c, errors.New("credentials require a canonical absolute path")
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return c, fmt.Errorf("open credential file: %w", err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return c, err
	}
	mode := info.Mode()
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !mode.IsRegular() || mode.Perm()&0077 != 0 ||
		stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 || info.Size() < 96 || info.Size() > 128 {
		return c, errors.New("expected an owner-only single-link credential file of 96 to 128 bytes")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 129))
	defer clear(raw)
	if err != nil || int64(len(raw)) != info.Size() {
		return c, errors.New("credential file read failed")
	}
	copy(c.Witness[:], raw[:32])
	copy(c.Ledger[:], raw[32:64])
	copy(c.AK[:], raw[64:96])
	c.Owner = append([]byte(nil), raw[96:]...)
	return c, nil
}

func deviceReceipt(pcr, nonce [32]byte, path string, create bool, out io.Writer) error {
	c, err := readCredentials(path)
	if err != nil {
		return err
	}
	defer func() {
		clear(c.Witness[:])
		clear(c.Ledger[:])
		clear(c.AK[:])
		clear(c.Owner)
	}()
	const device = "/dev/tpmrm0"
	fd, err := unix.Open(device, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), device)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR {
		return errors.New("expected the TPM resource-manager character device")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("exclusive TPM enrollment: %w", err)
	}
	op := enrollment.Check
	if create {
		op = enrollment.Enroll
	}
	receipt, err := op(f, pcr, nonce, c)
	if err != nil {
		return err
	}
	return stdjson.NewEncoder(out).Encode(receipt)
}

func verify(pcr, nonce [32]byte, spki, qualified string, in io.Reader, out io.Writer) error {
	if _, err := hexField(spki, 32); err != nil {
		return fmt.Errorf("AK SPKI: %w", err)
	}
	if _, err := hexField(qualified, 34); err != nil {
		return fmt.Errorf("AK qualified name: %w", err)
	}
	const limit = 4096
	raw, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil || len(raw) > limit {
		return errors.New("receipt read failed")
	}
	var r enrollment.Receipt
	if err := json.Unmarshal(raw, &r, json.RejectUnknownMembers(true)); err != nil {
		return errors.New("invalid receipt JSON")
	}
	policy, err := enrollment.PolicyDigest(pcr)
	if err != nil {
		return err
	}
	id, err := enrollment.Verify(r, nonce, policy)
	if err != nil {
		return err
	}
	if id.AKSPKI != spki || id.Qualified != qualified {
		return errors.New("creation proof does not use the independently authenticated AK")
	}
	return stdjson.NewEncoder(out).Encode(id)
}

func run(args []string, in io.Reader, out io.Writer) error {
	if len(args) != 4 && len(args) != 5 {
		return errors.New(usage)
	}
	pcr, err := hexField(args[1], 32)
	if err != nil {
		return fmt.Errorf("PCR composite: %w", err)
	}
	nonce, err := hexField(args[2], 32)
	if err != nil {
		return fmt.Errorf("reviewer nonce: %w", err)
	}
	switch {
	case (args[0] == "create" || args[0] == "check") && len(args) == 4:
		return deviceReceipt([32]byte(pcr), [32]byte(nonce), args[3], args[0] == "create", out)
	case args[0] == "verify" && len(args) == 5:
		return verify([32]byte(pcr), [32]byte(nonce), args[3], args[4], in, out)
	default:
		return errors.New(usage)
	}
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "Witness enrollment refused:", err)
		os.Exit(1)
	}
}
