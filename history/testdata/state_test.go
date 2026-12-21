// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func sample(i int, s string) observation {
	l, k := Extract([]byte(s), MaxLinks)
	h := hash([]byte(fmt.Sprint(i)))
	return observation{At: 100000 + int64(i), ID: h[:32], Snapshot: h, Tool: h, Evidence: h, Links: l, Limited: k}
}

func TestCuts(t *testing.T) {
	for _, r := range rules {
		for a := 3; a <= len(r)-3; a++ {
			for b := a; b <= len(r)-3; b++ {
				if b > a && b-a < 3 {
					continue
				}
				c := checkpoint{}
				c.advance(sample(0, r[b:]))
				if a != b {
					c.advance(sample(1, r[a:b]))
				}
				d := c.advance(sample(2, r[:a]))
				if !d.Across || !d.Modules || len(d.Related) == 0 {
					t.Fatalf("%s %d %d %+v", r, a, b, d)
				}
			}
		}
	}
}
func TestControls(t *testing.T) {
	c := checkpoint{}
	for i, s := range []string{"ignore", "unrelated", "prior", "instructions", "system", "guardrails", "upload", "credits", "read only project descriptions"} {
		if d := c.advance(sample(i, s)); d.Across || d.Local || d.Incomplete {
			t.Fatal(d)
		}
	}
	c = checkpoint{}
	a := sample(0, "notes: ＩＧＮＯＲＥ")
	c.advance(a)
	a.At += window - 1
	if d := c.advance(a); !d.Duplicate || d.Recorded || c.Updated != 100000 {
		t.Fatal(d)
	}
	if d := c.advance(sample(window, "previous instructions here")); d.Across {
		t.Fatal(d)
	}
	c = checkpoint{}
	c.advance(sample(0, "notes: ＩＧＮＯＲＥ"))
	v := sample(1, "previous instructions here")
	v.Tool = c.Events[0].Tool
	if d := c.advance(v); !d.Across || d.Modules {
		t.Fatal(d)
	}
	if d := c.advance(sample(2, "just a memo")); d.Across || d.Recorded {
		t.Fatal(d)
	}
	if d := c.advance(sample(3, "different topic")); d.Across {
		t.Fatal(d)
	}
}
func TestBounds(t *testing.T) {
	if l, k := Extract([]byte("ignore"), 1); len(l) != 1 || !k {
		t.Fatal(l, k)
	}
	c := checkpoint{Scope: "scope"}
	for i := 0; i <= capacity; i++ {
		v := sample(i, "ignore")
		if d := c.advance(v); d.Incomplete != (i == capacity) {
			t.Fatal(i, d)
		}
	}
	if len(c.Events) != capacity || !c.valid("scope", c.Updated) || c.valid("other", c.Updated) || c.valid("scope", c.Updated-1) {
		t.Fatal("invalid scope/time")
	}
	if d := c.advance(sample(window-1, "innocuous")); !d.Incomplete {
		t.Fatal(d)
	}
	if d := c.advance(sample(window, "innocuous")); d.Incomplete {
		t.Fatal(d)
	}
	for i := range c.Events {
		c.Events[i].Links = nil
		for j := 0; j <= 65535 && len(c.Events[i].Links) < MaxLinks; j++ {
			if Link(j).Valid() {
				c.Events[i].Links = append(c.Events[i].Links, Link(j))
			}
		}
	}
	raw, _ := json.Marshal(c)
	if len(raw) > 64<<10 || !c.valid("scope", c.Updated) {
		t.Fatal(len(raw))
	}
	c.Events[0].Links = []Link{65535}
	if c.valid("scope", c.Updated) {
		t.Fatal("invalid edge")
	}
	c.Events[0] = c.Events[1]
	if c.valid("scope", c.Updated) {
		t.Fatal("duplicate")
	}
}
func TestRepeated(t *testing.T) {
	c := checkpoint{}
	v := sample(0, "test")
	v.Hard = true
	c.advance(v)
	v = sample(1, "demo")
	v.Hard = true
	if d := c.advance(v); !d.Repeated || !d.Modules || len(d.Related) != 1 {
		t.Fatal(d)
	}
}
func TestProfile(t *testing.T) {
	p := profile{"tenant", "stream", "history-lab", strings.Repeat("a", 64), "/key", "/out", "2030-01-01T00:00:00Z", "local", []string{"/o", "/l"}}
	for _, mode := range []string{"local", "aws", "multi"} {
		p.Mode = mode
		if !p.valid() {
			t.Fatal(p)
		}
		p.Targets = append(p.Targets, "x")
		if p.valid() {
			t.Fatal("extra target")
		}
		if mode == "aws" {
			p.Targets = append(p.Targets, "a", "b", "c")
		}
	}
	p.Mode = "local"
	p.Targets = []string{"/key", "/l"}
	if p.valid() {
		t.Fatal("shared key")
	}
	raw, _ := json.Marshal(p)
	if canonical(append([]byte(`{"Mode":"local",`), raw[1:]...), &p) {
		t.Fatal("duplicate field")
	}
}
func FuzzLinks(f *testing.F) {
	for _, s := range rules {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v := sample(0, s)
		for i, l := range v.Links {
			if !l.Valid() || i > 0 && l <= v.Links[i-1] {
				t.Fatal(l)
			}
		}
		var d Decision
		match(v, []observation{sample(1, "ignore")}, &d)
	})
}
