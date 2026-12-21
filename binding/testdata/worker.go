//go:build worker

// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"encoding/json"
	"os"
)

func main() {
	wd, e := os.Getwd()
	if e != nil || wd != "/workspace" {
		os.Exit(1)
	}
	files, e := os.ReadDir(".")
	if e != nil || len(files) != 1 || files[0].Name() != "plan" {
		os.Exit(1)
	}
	b, e := os.ReadFile("plan")
	if e != nil {
		os.Exit(1)
	}
	effect, ok := simulate(b)
	if !ok || json.NewEncoder(os.Stdout).Encode(effect) != nil {
		os.Exit(1)
	}
}
