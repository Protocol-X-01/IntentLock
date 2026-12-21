// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"golang.org/x/sys/unix"

	"intentlock/azure-evidence/openhcl"
)

func run(args []string) error {
	if len(args) != 2 {
		return errors.New("usage: azure-collect snp-challenge-hex tpm-challenge-hex")
	}
	if len(args[0]) != 128 || len(args[1]) != 64 {
		return errors.New("expected 64-byte SNP and 32-byte TPM challenges")
	}
	snp, err := hex.DecodeString(args[0])
	if err != nil || len(snp) != 64 {
		return errors.New("expected 64-byte SNP challenge")
	}
	quote, err := hex.DecodeString(args[1])
	if err != nil || len(quote) != 32 {
		return errors.New("expected 32-byte TPM challenge")
	}
	const path = "/dev/tpmrm0"
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		unix.Close(fd)
		return errors.New("cannot open the TPM resource manager")
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || stat.Mode()&(os.ModeDevice|os.ModeCharDevice) != os.ModeDevice|os.ModeCharDevice {
		return errors.New("expected the TPM resource-manager character device")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("exclusive TPM collection: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { f.Close() })
	defer stop()
	evidence, err := openhcl.Collect(ctx, transport.FromReadWriter(f), [64]byte(snp), [32]byte(quote))
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(evidence)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "Azure collection refused:", err)
		os.Exit(1)
	}
}
