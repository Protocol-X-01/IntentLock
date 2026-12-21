//go:build linux && (amd64 || arm64)

// Copyright 2026 Protocol-X. See LICENSE.
package main

import filter "intentlock/internal/restrict"

func guard() error                       { return filter.Install(-1, -1, -1) }
func restrict(mem, tmp, store int) error { return filter.Install(mem, tmp, store) }
