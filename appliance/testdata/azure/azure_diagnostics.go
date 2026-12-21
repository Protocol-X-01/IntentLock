// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"os"

	tpm "github.com/google/go-tpm/legacy/tpm2"
	"golang.org/x/sys/unix"
)

// Report only public pre-provisioning measurements on the restricted lab console.
// The verifier still authenticates the PCRs in a fresh quote.
func writeAzureBootDiagnostics(console io.Writer) {
	device, err := tpm.OpenTPM("/dev/tpmrm0")
	if err != nil {
		return
	}
	defer device.Close()
	for i := 0; i <= 11; i++ {
		value, err := tpm.ReadPCR(device, i, tpm.AlgSHA256)
		if err == nil && len(value) == 32 {
			fmt.Fprintf(console, "intentlock-lab: pcr %d %x\n", i, value)
		}
	}
	if unix.Mount("securityfs", "/security", "securityfs", unix.MS_RDONLY|unix.MS_NODEV|unix.MS_NOSUID|unix.MS_NOEXEC, "") != nil {
		return
	}
	defer unix.Unmount("/security", 0)
	writeAzureLog(console, "tpm", "/security/tpm0/binary_bios_measurements")
	writeAzureLog(console, "ima", "/security/integrity/ima/ascii_runtime_measurements_sha256")
}

func writeAzureLog(console io.Writer, kind, path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	const max = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || len(raw) == 0 || len(raw) > max {
		return
	}
	const chunkSize = 192
	for offset := 0; offset < len(raw); offset += chunkSize {
		encoded := base64.StdEncoding.EncodeToString(raw[offset:min(len(raw), offset+chunkSize)])
		fmt.Fprintf(console, "intentlock-lab: %s %d %s\n", kind, offset, encoded)
	}
	fmt.Fprintf(console, "intentlock-lab: %s bytes %d\n", kind, len(raw))
}
