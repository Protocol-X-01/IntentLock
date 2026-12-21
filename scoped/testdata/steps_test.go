// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestVisibility(t *testing.T) {
	h := strings.Repeat("c", 64)
	for _, target := range []string{"/shared/drafts/a.md", "/home/E-123/a.txt", "/home/E-124/a.md", "/shared/drafts/a/../b.txt", "/shared/drafts/b.sh", "/home/E-123/.config", "/shared/drafts/dir/c.md"} {
		s := Scope{"E-123", "me@example.test", h, "write_file", target}
		v, _ := json.Marshal(target)
		p := Plan{h, s.Tool, 16, map[string]json.RawMessage{"path": v, "content": []byte(`"draft"`)}}
		raw, _ := json.Marshal(Operation{s, p})
		x, ok := simulate(raw)
		if ok != (target == "/shared/drafts/a.md" || target == "/home/E-123/a.txt") || ok && x.TargetDigest != digestOf([]byte(target)) {
			t.Fatal(target)
		}
	}
}
func FuzzScope(f *testing.F) {
	f.Add("/home/E-123/test.txt", "ok")
	f.Add("/shared/drafts/test.md", "ok")
	f.Fuzz(func(t *testing.T, d, v string) {
		h := strings.Repeat("c", 64)
		s := Scope{"E-123", "me@example.test", h, "write_file", d}
		u, _ := json.Marshal(d)
		b, _ := json.Marshal(v)
		p := Plan{h, s.Tool, 16, map[string]json.RawMessage{"path": u, "content": b}}
		raw, _ := json.Marshal(Operation{s, p})
		if x, ok := simulate(raw); ok && (!s.valid() || x.TargetDigest != digestOf([]byte(d))) {
			t.Fatal("wrong route")
		}
	})
}
