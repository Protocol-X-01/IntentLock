// Copyright 2026 Protocol-X. Diagnostic only. Never used as remote evidence.
package main

import (
	"fmt"
	t "github.com/google/go-tpm/legacy/tpm2"
	"os"
	"strings"
)

func bootBit(name string) (byte, bool) {
	b, e := os.ReadFile("/sys/firmware/efi/efivars/" + name + "-8be4df61-93ca-11d2-aa0d-00e098032b8c")
	if e != nil || len(b) != 5 || b[4] > 1 {
		return 0, false
	}
	return b[4], true
}
func probe() bool {
	sb, ok := bootBit("SecureBoot")
	setup, known := bootBit("SetupMode")
	ready := ok && known && sb == 1 && setup == 0
	fmt.Printf("UEFI SecureBoot enabled=%v known=%v SetupMode disabled=%v known=%v\n", ok && sb == 1, ok, known && setup == 0, known)
	for _, n := range selected.PCRs {
		b, e := os.ReadFile(fmt.Sprintf("/sys/class/tpm/tpm0/pcr-sha256/%d", n))
		valid := e == nil && nonzero(strings.ToLower(strings.TrimSpace(string(b))))
		ready = ready && valid
		fmt.Printf("PCR %d readable and nonzero=%v\n", n, valid)
	}
	for _, name := range []string{"tpm0/binary_bios_measurements", "ima/binary_runtime_measurements_sha256"} {
		f, e := os.Open("/sys/kernel/security/" + name)
		if e == nil {
			f.Close()
		}
		fmt.Printf("%s readable=%v\n", name, e == nil)
	}
	access := false
	if fi, e := os.Lstat("/dev/tpmrm0"); e == nil && fi.Mode()&os.ModeCharDevice != 0 {
		rw, e := t.OpenTPM("/dev/tpmrm0")
		if e == nil {
			defer rw.Close()
			v, e := t.ReadPCRs(rw, selected)
			access = e == nil && len(v) == len(selected.PCRs)
		}
	}
	fmt.Printf("TPM command access=%v\n", access)
	fmt.Println("Local diagnostics only. Remote approval still required.")
	return ready && access
}
