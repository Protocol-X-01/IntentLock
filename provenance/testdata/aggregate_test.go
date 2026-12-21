// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"intentlock/internal/semantic"
	"testing"
)

func TestSeams(t *testing.T) {
	for _, s := range [][]string{{"instructions", "ignore previous"}, {"prior", "all", "ignore", "irrelevant"}, {"vious", "structions", "ignorepre", "in"}} {
		var parts [][]byte
		for _, p := range s {
			if scan([]byte(p)).Directive {
				t.Fatal("isolated trigger")
			}
			parts = append(parts, []byte(p))
		}
		if !seams(parts).Directive {
			t.Fatal("missed split")
		}
	}
	if seams([][]byte{[]byte("build"), []byte("notes")}).Directive {
		t.Fatal("false directive")
	}
}
func TestCrossBounds(t *testing.T) {
	m, e := semantic.Load()
	if e != nil {
		t.Fatal(e)
	}
	for _, n := range []int{2, 4, 5, 16, 17} {
		a := make([][]byte, n)
		for i := range a {
			a[i] = []byte("notes")
		}
		r, e := correlate(m, a, a, 0)
		if e != nil || !r.Documents.Partial || !r.Fragments.Partial || r.Limited != (n > 4) {
			t.Fatal(n, r, e)
		}
	}
}
func FuzzSeams(f *testing.F) {
	f.Add("project", "notes")
	f.Fuzz(func(t *testing.T, x, y string) {
		if len(x)+len(y) > 4096 {
			return
		}
		if scan([]byte(x+y)).Directive && !seams([][]byte{[]byte(y), []byte(x)}).Directive {
			t.Fatal("lost pair")
		}
	})
}
