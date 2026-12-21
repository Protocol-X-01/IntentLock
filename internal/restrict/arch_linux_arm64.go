// Copyright 2026 Protocol-X. See LICENSE.
package restrict

import "golang.org/x/sys/unix"

const nativeArch = unix.AUDIT_ARCH_AARCH64

var platformCalls = []uint32{}
