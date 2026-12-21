// Copyright 2026 Protocol-X. See LICENSE.
// Deterministic offline inventory. Does not interpret scripts, hooks or markup.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type item struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	Hash   string `json:"sha256"`
	Review bool   `json:"review_configuration,omitempty"`
}

func review(p string) bool {
	p = strings.ToLower(p)
	switch filepath.Base(p) {
	case "agents.md", "claude.md", "skill.md", ".mcp.json", "mcp.json", ".env", ".gitmodules":
		return true
	}
	for _, d := range []string{"/.git/hooks/", "/.vscode/", "/.claude/", "/.github/workflows/", "/.codex/", "/.cursor/"} {
		if strings.Contains("/"+p, d) {
			return true
		}
	}
	return false
}
func main() {
	if wd, e := os.Getwd(); e != nil || wd != "/workspace" {
		os.Exit(1)
	}
	entries := []item{}
	e := filepath.WalkDir(".", func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fs.ErrInvalid
		}
		f, e := os.Open(p)
		if e != nil {
			return e
		}
		defer f.Close()
		h := sha256.New()
		n, e := io.Copy(h, f)
		if e != nil {
			return e
		}
		entries = append(entries, item{p, n, fmt.Sprintf("%x", h.Sum(nil)), review(p)})
		return nil
	})
	if e != nil || json.NewEncoder(os.Stdout).Encode(entries) != nil {
		os.Exit(1)
	}
}
