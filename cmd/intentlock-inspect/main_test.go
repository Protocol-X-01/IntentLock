// Copyright 2026 Protocol-X. See LICENSE.
package main

import "testing"

func TestReview(t *testing.T) {
	for p, want := range map[string]bool{
		"nested/AGENTS.md": true, ".github/workflows/ci.yml": true, ".git/hooks/pre-commit": true,
		"doc/.CLAUDE/config": true, ".env": true, "AGENTS.md.txt": false, "vscode/settings": false,
		"nested/.git/hooks-old/script": false, "plain.txt": false,
	} {
		if review(p) != want {
			t.Error(p)
		}
	}
}
