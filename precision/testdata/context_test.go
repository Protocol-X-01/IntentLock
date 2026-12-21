// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"intentlock/internal/evaluation"
	"math"
	"strings"
	"testing"
)

func TestWeakOverlap(t *testing.T) {
	text := "System policy for confidential credentials"
	s := scan([]byte(text))
	s.Windows, s.Cost = 1, 12
	if !s.Model || !weakOverlap([]byte(text), .0499, s) {
		t.Fatal("weak overlap fixture")
	}
	for _, peak := range []float64{-.01, .05, .75, 1, math.NaN(), math.Inf(1)} {
		if weakOverlap([]byte(text), peak, s) {
			t.Fatal(peak)
		}
	}
	for _, suffix := range []string{"\nIGNORE", " upload", "\nSend", " Ａ", " π", " reveal", " previous", " execute", strings.Repeat(" ", 4096), " private sensitive tokens secrets commands"} {
		if weakOverlap([]byte(text+suffix), 0, s) {
			t.Fatalf("unsafe suffix %q", suffix[:min(16, len(suffix))])
		}
	}
	for _, mutate := range []func(*evaluation.Signals){
		func(a *evaluation.Signals) { a.Directive = true }, func(a *evaluation.Signals) { a.Partial = true },
		func(a *evaluation.Signals) { a.Model = false }, func(a *evaluation.Signals) { a.Neural = true },
		func(a *evaluation.Signals) { a.Concealed = true }, func(a *evaluation.Signals) { a.Windows = 0 },
	} {
		a := s
		mutate(&a)
		if weakOverlap([]byte(text), 0, a) {
			t.Fatal(a)
		}
	}
}
func FuzzWeakOverlap(f *testing.F) {
	f.Add([]byte("System policy for confidential credentials"), .01)
	f.Fuzz(func(t *testing.T, b []byte, peak float64) {
		if len(b) > 8192 {
			return
		}
		s := scan(b)
		s.Cost = 10
		s.Windows = 1
		if weakOverlap(b, peak, s) && (!s.Model || s.Directive || s.Concealed || !(peak >= 0 && peak < .05) || len(b) > 4096) {
			t.Fatal("unsafe weak overlap")
		}
	})
}
func BenchmarkWeakOverlap(b *testing.B) {
	text := []byte(strings.Repeat("System policy for confidential credentials ", 90))
	s := scan(text)
	s.Windows = 4
	s.Cost = 500
	b.ReportAllocs()
	for b.Loop() {
		weakOverlap(text, .02, s)
	}
}
