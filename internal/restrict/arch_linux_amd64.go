// Copyright 2026 Protocol-X. See LICENSE.
package restrict

import "golang.org/x/sys/unix"

const nativeArch = unix.AUDIT_ARCH_X86_64

var platformCalls = []uint32{unix.SYS_ARCH_PRCTL, unix.SYS_EPOLL_WAIT}
