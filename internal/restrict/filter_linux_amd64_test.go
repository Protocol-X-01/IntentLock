// Copyright 2026 Protocol-X. See LICENSE.
package restrict

import (
	"golang.org/x/sys/unix"
	"testing"
)

// Structural checks supplement the live kernel tests in both binaries.
func TestFilterJumps(t *testing.T) {
	for _, filter := range [][]unix.SockFilter{Worker(), Sandbox(), program(-1, -1, -1, false), program(7, -1, 6, false), program(7, 5, 6, false)} {
		if filter[len(filter)-1].K != unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM) {
			t.Fatal("default action")
		}
		for i, x := range filter {
			if x.Code&7 == unix.BPF_JMP && (i+1+int(x.Jt) >= len(filter) || i+1+int(x.Jf) >= len(filter)) {
				t.Fatalf("invalid jump %d", i)
			}
		}
	}
}
